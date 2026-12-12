package com.gwitko.conduit

import android.app.Activity
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.PackageManager
import android.util.Log
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import org.openintents.ssh.authentication.ISshAuthenticationService
import org.openintents.ssh.authentication.SshAuthenticationApi
import org.openintents.ssh.authentication.SshAuthenticationApiError
import org.openintents.ssh.authentication.SshAuthenticationConnection

class OpenKeychainSshAuthBridge(private val activity: Activity) {
    // Method calls, service callbacks and executeApiAsync results all run on the main thread.
    private val connection = SshAuthenticationConnection(activity.applicationContext, OPENKEYCHAIN_PACKAGE)
    private var bound = false
    private val waitingForService = mutableListOf<(ISshAuthenticationService?) -> Unit>()
    private var pendingOperation: PendingOperation? = null

    fun handle(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "isAvailable" -> result.success(isAvailable())
            "selectKey" -> execute(Operation.SelectKey, result)
            "getSshPublicKey" -> {
                val keyId = call.argument<String>("keyId")
                if (keyId.isNullOrBlank()) {
                    result.error("bad_arguments", "Expected non-empty keyId.", null)
                    return
                }
                execute(Operation.GetSshPublicKey(keyId), result)
            }
            "sign" -> {
                val keyId = call.argument<String>("keyId")
                val challenge = call.argument<ByteArray>("challenge")
                val hashAlgorithm = call.argument<Int>("hashAlgorithm")
                if (keyId.isNullOrBlank() || challenge == null || hashAlgorithm == null) {
                    result.error(
                        "bad_arguments",
                        "Expected keyId, challenge, and hashAlgorithm.",
                        null,
                    )
                    return
                }
                if (hashAlgorithm !in SshAuthenticationApi.SHA1..SshAuthenticationApi.RIPEMD160) {
                    result.error("bad_arguments", "Unsupported hashAlgorithm.", null)
                    return
                }
                execute(Operation.Sign(keyId, challenge, hashAlgorithm), result)
            }
            else -> result.notImplemented()
        }
    }

    fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?): Boolean {
        if (requestCode != OPENKEYCHAIN_REQUEST_CODE) return false
        val pending = pendingOperation ?: return false
        pendingOperation = null
        Log.d(
            TAG,
            "Received OpenKeychain activity result for ${pending.operation.name}: " +
                "resultCode=$resultCode, hasData=${data != null}",
        )
        if (resultCode == Activity.RESULT_CANCELED) {
            Log.w(TAG, "OpenKeychain interaction was cancelled for ${pending.operation.name}.")
            pending.result.error("cancelled", "OpenKeychain interaction was cancelled.", null)
            return true
        }
        if (data == null) {
            Log.w(TAG, "OpenKeychain returned no result Intent for ${pending.operation.name}.")
            pending.result.error(
                "user_interaction_failed",
                "OpenKeychain interaction returned no result.",
                null,
            )
            return true
        }
        if (pending.operation == Operation.SelectKey) {
            handleApiResult(pending.operation, data, pending.result)
        } else {
            Log.d(TAG, "Resuming OpenKeychain API after interaction for ${pending.operation.name}.")
            execute(pending.operation, pending.result, data)
        }
        return true
    }

    fun dispose() {
        pendingOperation?.result?.error("cancelled", "OpenKeychain operation was cancelled.", null)
        pendingOperation = null
        if (bound) {
            bound = false
            connection.disconnect()
        }
        serviceReady(null)
    }

    private fun isAvailable(): Boolean {
        val intent = Intent(SshAuthenticationApi.SERVICE_INTENT).setPackage(OPENKEYCHAIN_PACKAGE)
        return if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.TIRAMISU) {
            activity.packageManager.queryIntentServices(
                intent,
                PackageManager.ResolveInfoFlags.of(0),
            ).isNotEmpty()
        } else {
            @Suppress("DEPRECATION")
            activity.packageManager.queryIntentServices(intent, 0).isNotEmpty()
        }
    }

    private fun execute(
        operation: Operation,
        result: MethodChannel.Result,
        apiIntent: Intent = operation.toIntent(),
    ) {
        if (!isAvailable()) {
            result.error("unavailable", "OpenKeychain SSH authentication service is unavailable.", null)
            return
        }

        val service = connection.service
        if (service != null) {
            executeBound(service, operation, apiIntent, result)
            return
        }

        // connect() stores just one listener. Concurrent tabs must not replace it.
        waitingForService.add { agent ->
            if (agent == null) {
                result.error("unavailable", "Could not bind OpenKeychain SSH authentication service.", null)
            } else {
                executeBound(agent, operation, apiIntent, result)
            }
        }
        if (bound) return
        bound = connection.connect(object : SshAuthenticationConnection.OnBound {
            override fun onBound(sshAgent: ISshAuthenticationService) = serviceReady(sshAgent)
            override fun onError() {
                if (bound) {
                    bound = false
                    connection.disconnect()
                }
                serviceReady(null)
            }
        })
        if (!bound) serviceReady(null)
    }

    private fun serviceReady(agent: ISshAuthenticationService?) {
        waitingForService.forEach { it(agent) }
        waitingForService.clear()
    }

    private fun executeBound(
        sshAgent: ISshAuthenticationService,
        operation: Operation,
        apiIntent: Intent,
        result: MethodChannel.Result,
    ) {
        SshAuthenticationApi(activity.applicationContext, sshAgent).executeApiAsync(apiIntent) { response ->
            if (activity.isDestroyed || activity.isFinishing) {
                result.error("cancelled", "OpenKeychain operation was cancelled.", null)
            } else {
                handleApiResult(operation, response, result)
            }
        }
    }

    private fun handleApiResult(
        operation: Operation,
        apiResult: Intent,
        result: MethodChannel.Result,
    ) {
        if (operation == Operation.SelectKey &&
            !apiResult.hasExtra(SshAuthenticationApi.EXTRA_RESULT_CODE) &&
            apiResult.hasExtra(SshAuthenticationApi.EXTRA_KEY_ID)
        ) {
            Log.d(TAG, "OpenKeychain selectKey returned key metadata without result code.")
            handleSuccess(operation, apiResult, result)
            return
        }
        val resultCode = apiResult.getIntExtra(
            SshAuthenticationApi.EXTRA_RESULT_CODE,
            SshAuthenticationApi.RESULT_CODE_ERROR,
        )
        Log.d(
            TAG,
            "OpenKeychain API result for ${operation.name}: resultCode=$resultCode",
        )
        when (resultCode) {
            SshAuthenticationApi.RESULT_CODE_SUCCESS -> handleSuccess(operation, apiResult, result)
            SshAuthenticationApi.RESULT_CODE_USER_INTERACTION_REQUIRED -> {
                val pendingIntent = apiResult.getParcelableExtra<PendingIntent>(
                    SshAuthenticationApi.EXTRA_PENDING_INTENT,
                )
                if (pendingIntent == null) {
                    Log.w(
                        TAG,
                        "OpenKeychain requested interaction without PendingIntent for ${operation.name}.",
                    )
                    result.error(
                        "user_interaction_failed",
                        "OpenKeychain requested interaction without a PendingIntent.",
                        null,
                    )
                    return
                }
                launchPendingInteraction(operation, pendingIntent, result)
            }
            else -> {
                val error = apiResult.getParcelableExtra<SshAuthenticationApiError>(
                    SshAuthenticationApi.EXTRA_ERROR,
                )
                result.error(
                    "openkeychain_error",
                    error?.message ?: "OpenKeychain SSH authentication failed.",
                    null,
                )
            }
        }
    }

    private fun handleSuccess(operation: Operation, data: Intent, result: MethodChannel.Result) {
        when (operation) {
            Operation.SelectKey -> {
                val keyId = data.getStringExtra(SshAuthenticationApi.EXTRA_KEY_ID)
                val keyDescription = data.getStringExtra(SshAuthenticationApi.EXTRA_KEY_DESCRIPTION)
                    ?: "OpenKeychain key"
                if (keyId == null) {
                    Log.w(
                        TAG,
                        "OpenKeychain returned incomplete key selection: " +
                            "hasKeyId=false, hasDescription=${data.hasExtra(SshAuthenticationApi.EXTRA_KEY_DESCRIPTION)}",
                    )
                    result.error(
                        "openkeychain_error",
                        "OpenKeychain returned incomplete key selection.",
                        null,
                    )
                    return
                }
                result.success(mapOf("keyId" to keyId, "keyDescription" to keyDescription))
            }
            is Operation.GetSshPublicKey -> {
                val sshPublicKey = data.getStringExtra(SshAuthenticationApi.EXTRA_SSH_PUBLIC_KEY)
                if (sshPublicKey == null) {
                    Log.w(TAG, "OpenKeychain returned no SSH public key for ${operation.name}.")
                    result.error("openkeychain_error", "OpenKeychain returned no SSH public key.", null)
                    return
                }
                result.success(mapOf("sshPublicKey" to sshPublicKey))
            }
            is Operation.Sign -> {
                val signature = data.getByteArrayExtra(SshAuthenticationApi.EXTRA_SIGNATURE)
                if (signature == null) {
                    Log.w(TAG, "OpenKeychain returned no SSH signature for ${operation.name}.")
                    result.error("openkeychain_error", "OpenKeychain returned no SSH signature.", null)
                    return
                }
                result.success(signature)
            }
        }
    }

    private fun launchPendingInteraction(
        operation: Operation,
        pendingIntent: PendingIntent,
        result: MethodChannel.Result,
    ) {
        if (pendingOperation != null) {
            result.error("user_interaction_failed", "Another OpenKeychain interaction is pending.", null)
            return
        }
        pendingOperation = PendingOperation(operation, result)
        try {
            Log.d(TAG, "Launching OpenKeychain pending interaction for ${operation.name}.")
            activity.startIntentSenderForResult(
                pendingIntent.intentSender,
                OPENKEYCHAIN_REQUEST_CODE,
                null,
                0,
                0,
                0,
            )
        } catch (error: Exception) {
            pendingOperation = null
            Log.w(TAG, "Could not launch OpenKeychain interaction for ${operation.name}.", error)
            result.error(
                "user_interaction_failed",
                error.message ?: "Could not launch OpenKeychain interaction.",
                null,
            )
        }
    }

    private sealed class Operation {
        object SelectKey : Operation()
        class GetSshPublicKey(val keyId: String) : Operation()
        class Sign(val keyId: String, val challenge: ByteArray, val hashAlgorithm: Int) : Operation()

        fun toIntent(): Intent {
            val intent = Intent(action)
            when (this) {
                SelectKey -> Unit
                is GetSshPublicKey -> intent.putExtra(SshAuthenticationApi.EXTRA_KEY_ID, keyId)
                is Sign -> {
                    intent.putExtra(SshAuthenticationApi.EXTRA_KEY_ID, keyId)
                    intent.putExtra(SshAuthenticationApi.EXTRA_CHALLENGE, challenge)
                    intent.putExtra(SshAuthenticationApi.EXTRA_HASH_ALGORITHM, hashAlgorithm)
                }
            }
            return intent
        }

        private val action: String
            get() = when (this) {
                SelectKey -> SshAuthenticationApi.ACTION_SELECT_KEY
                is GetSshPublicKey -> SshAuthenticationApi.ACTION_GET_SSH_PUBLIC_KEY
                is Sign -> SshAuthenticationApi.ACTION_SIGN
            }

        val name: String
            get() = when (this) {
                SelectKey -> "selectKey"
                is GetSshPublicKey -> "getSshPublicKey"
                is Sign -> "sign"
            }
    }

    private data class PendingOperation(
        val operation: Operation,
        val result: MethodChannel.Result,
    )

    companion object {
        private const val TAG = "OpenKeychainSshAuth"
        private const val OPENKEYCHAIN_PACKAGE = "org.sufficientlysecure.keychain"
        private const val OPENKEYCHAIN_REQUEST_CODE = 3001
    }
}
