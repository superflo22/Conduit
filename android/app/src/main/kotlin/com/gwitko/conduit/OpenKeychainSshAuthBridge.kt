package com.gwitko.conduit

import android.app.Activity
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.PackageManager
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import org.openintents.ssh.authentication.ISshAuthenticationService
import org.openintents.ssh.authentication.SshAuthenticationApi
import org.openintents.ssh.authentication.SshAuthenticationApiError
import org.openintents.ssh.authentication.SshAuthenticationConnection
import java.util.concurrent.atomic.AtomicBoolean

class OpenKeychainSshAuthBridge(private val activity: Activity) {
    private val lock = Any()
    private var connection: SshAuthenticationConnection? = null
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
        val pending = synchronized(lock) { pendingOperation } ?: return false
        if (requestCode != OPENKEYCHAIN_REQUEST_CODE) return false
        synchronized(lock) { pendingOperation = null }
        if (resultCode == Activity.RESULT_CANCELED) {
            pending.result.error("cancelled", "OpenKeychain interaction was cancelled.", null)
            return true
        }
        execute(pending.operation, pending.result)
        return true
    }

    fun dispose() {
        synchronized(lock) {
            pendingOperation?.result?.error("cancelled", "OpenKeychain operation was cancelled.", null)
            pendingOperation = null
            connection?.let { current ->
                if (current.isConnected) {
                    runCatching { current.disconnect() }
                }
            }
            connection = null
        }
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

    private fun execute(operation: Operation, result: MethodChannel.Result) {
        if (!isAvailable()) {
            result.error("unavailable", "OpenKeychain SSH authentication service is unavailable.", null)
            return
        }

        val currentConnection = synchronized(lock) {
            connection ?: SshAuthenticationConnection(activity.applicationContext, OPENKEYCHAIN_PACKAGE)
                .also { connection = it }
        }
        val completed = AtomicBoolean(false)
        val connected = currentConnection.connect(object : SshAuthenticationConnection.OnBound {
            override fun onBound(sshAgent: ISshAuthenticationService) {
                if (!completed.compareAndSet(false, true)) return
                Thread { executeBound(sshAgent, operation, result) }.start()
            }

            override fun onError() {
                if (!completed.compareAndSet(false, true)) return
                result.error("unavailable", "OpenKeychain SSH authentication service disconnected.", null)
            }
        })
        if (!connected && completed.compareAndSet(false, true)) {
            result.error("unavailable", "Could not bind OpenKeychain SSH authentication service.", null)
        }
    }

    private fun executeBound(
        sshAgent: ISshAuthenticationService,
        operation: Operation,
        result: MethodChannel.Result,
    ) {
        val apiResult = try {
            SshAuthenticationApi(activity.applicationContext, sshAgent).executeApi(operation.toIntent())
        } catch (error: Throwable) {
            result.error(
                "openkeychain_error",
                error.message ?: "OpenKeychain SSH authentication failed.",
                null,
            )
            return
        }
        when (apiResult.getIntExtra(SshAuthenticationApi.EXTRA_RESULT_CODE, SshAuthenticationApi.RESULT_CODE_ERROR)) {
            SshAuthenticationApi.RESULT_CODE_SUCCESS -> handleSuccess(operation, apiResult, result)
            SshAuthenticationApi.RESULT_CODE_USER_INTERACTION_REQUIRED -> {
                val pendingIntent = apiResult.getParcelableExtra<PendingIntent>(
                    SshAuthenticationApi.EXTRA_PENDING_INTENT,
                )
                if (pendingIntent == null) {
                    result.error(
                        "user_interaction_failed",
                        "OpenKeychain requested interaction without a PendingIntent.",
                        null,
                    )
                    return
                }
                activity.runOnUiThread { launchPendingInteraction(operation, pendingIntent, result) }
            }
            else -> result.error("openkeychain_error", openKeychainErrorMessage(apiResult), null)
        }
    }

    private fun handleSuccess(operation: Operation, data: Intent, result: MethodChannel.Result) {
        when (operation) {
            Operation.SelectKey -> {
                val keyId = data.getStringExtra(SshAuthenticationApi.EXTRA_KEY_ID)
                val keyDescription = data.getStringExtra(SshAuthenticationApi.EXTRA_KEY_DESCRIPTION)
                if (keyId == null || keyDescription == null) {
                    result.error("openkeychain_error", "OpenKeychain returned incomplete key selection.", null)
                    return
                }
                result.success(mapOf("keyId" to keyId, "keyDescription" to keyDescription))
            }
            is Operation.GetSshPublicKey -> {
                val sshPublicKey = data.getStringExtra(SshAuthenticationApi.EXTRA_SSH_PUBLIC_KEY)
                if (sshPublicKey == null) {
                    result.error("openkeychain_error", "OpenKeychain returned no SSH public key.", null)
                    return
                }
                result.success(mapOf("sshPublicKey" to sshPublicKey))
            }
            is Operation.Sign -> {
                val signature = data.getByteArrayExtra(SshAuthenticationApi.EXTRA_SIGNATURE)
                if (signature == null) {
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
        synchronized(lock) {
            if (pendingOperation != null) {
                result.error("user_interaction_failed", "Another OpenKeychain interaction is pending.", null)
                return
            }
            pendingOperation = PendingOperation(operation, result)
        }
        try {
            activity.startIntentSenderForResult(
                pendingIntent.intentSender,
                OPENKEYCHAIN_REQUEST_CODE,
                null,
                0,
                0,
                0,
            )
        } catch (error: Exception) {
            synchronized(lock) { pendingOperation = null }
            result.error(
                "user_interaction_failed",
                error.message ?: "Could not launch OpenKeychain interaction.",
                null,
            )
        }
    }

    private fun openKeychainErrorMessage(data: Intent): String {
        val error = data.getParcelableExtra<SshAuthenticationApiError>(SshAuthenticationApi.EXTRA_ERROR)
        return error?.message ?: "OpenKeychain SSH authentication failed."
    }

    private sealed class Operation {
        object SelectKey : Operation()
        data class GetSshPublicKey(val keyId: String) : Operation()
        data class Sign(val keyId: String, val challenge: ByteArray, val hashAlgorithm: Int) : Operation() {
            override fun equals(other: Any?): Boolean {
                if (this === other) return true
                if (javaClass != other?.javaClass) return false
                other as Sign
                return keyId == other.keyId &&
                    challenge.contentEquals(other.challenge) &&
                    hashAlgorithm == other.hashAlgorithm
            }

            override fun hashCode(): Int {
                var result = keyId.hashCode()
                result = 31 * result + challenge.contentHashCode()
                result = 31 * result + hashAlgorithm
                return result
            }
        }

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
    }

    private data class PendingOperation(
        val operation: Operation,
        val result: MethodChannel.Result,
    )

    companion object {
        private const val OPENKEYCHAIN_PACKAGE = "org.sufficientlysecure.keychain"
        private const val OPENKEYCHAIN_REQUEST_CODE = 3001
    }
}
