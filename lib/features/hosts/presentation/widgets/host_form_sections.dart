import 'package:conduit/features/hosts/domain/saved_host.dart';
import 'package:conduit/features/hosts/domain/ssh_key.dart';
import 'package:conduit/features/hosts/presentation/widgets/auth_method_picker.dart';
import 'package:conduit/features/hosts/presentation/widgets/hardware_key_list.dart';
import 'package:conduit/features/hosts/presentation/widgets/host_form_chrome.dart';
import 'package:conduit/features/hosts/presentation/widgets/key_source_actions.dart';
import 'package:conduit/features/hosts/presentation/widgets/ssh_key_summary.dart';
import 'package:conduit/features/hosts/presentation/widgets/tag_editor.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

class HostConnectionSection extends StatelessWidget {
  const HostConnectionSection({
    required this.nameController,
    required this.hostController,
    required this.portController,
    required this.usernameController,
    required this.requiredValidator,
    required this.portValidator,
    super.key,
  });

  final TextEditingController nameController;
  final TextEditingController hostController;
  final TextEditingController portController;
  final TextEditingController usernameController;
  final FormFieldValidator<String> requiredValidator;
  final FormFieldValidator<String> portValidator;

  @override
  Widget build(BuildContext context) {
    return HostFormSectionCard(
      icon: Icons.dns_rounded,
      title: 'Connection',
      caption: 'Where to reach this machine.',
      children: [
        TextFormField(
          controller: nameController,
          decoration: const InputDecoration(
            labelText: 'Display name',
            hintText: 'production-edge-01',
            prefixIcon: Icon(Icons.label_important_outline_rounded),
          ),
          textInputAction: TextInputAction.next,
          validator: requiredValidator,
        ),
        const SizedBox(height: 12),
        Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Expanded(
              flex: 3,
              child: TextFormField(
                controller: hostController,
                decoration: const InputDecoration(
                  labelText: 'Host or IP',
                  hintText: 'edge.example.com',
                  prefixIcon: Icon(Icons.public_rounded),
                ),
                keyboardType: TextInputType.url,
                textInputAction: TextInputAction.next,
                validator: requiredValidator,
              ),
            ),
            const SizedBox(width: 10),
            Expanded(
              child: TextFormField(
                controller: portController,
                decoration: const InputDecoration(labelText: 'Port'),
                keyboardType: TextInputType.number,
                inputFormatters: [FilteringTextInputFormatter.digitsOnly],
                textInputAction: TextInputAction.next,
                validator: portValidator,
              ),
            ),
          ],
        ),
        const SizedBox(height: 12),
        TextFormField(
          controller: usernameController,
          decoration: const InputDecoration(
            labelText: 'Username',
            prefixIcon: Icon(Icons.person_outline_rounded),
          ),
          textInputAction: TextInputAction.next,
        ),
      ],
    );
  }
}

class HostAuthenticationSection extends StatelessWidget {
  const HostAuthenticationSection({
    required this.authMethod,
    required this.passwordController,
    required this.privateKeyController,
    required this.passphraseController,
    required this.showPassword,
    required this.showPassphrase,
    required this.forwardAgent,
    required this.externalAuthOfferKey,
    required this.keyInspection,
    required this.hardwareKeys,
    required this.hardwareKeyInspections,
    required this.hardwareKeysError,
    required this.openKeychainKeyDescription,
    required this.openKeychainSshPublicKey,
    required this.openKeychainAvailable,
    required this.openKeychainLoading,
    required this.openKeychainError,
    required this.requiredValidator,
    required this.keyMaterialValidator,
    required this.onAuthMethodChanged,
    required this.onTogglePasswordVisibility,
    required this.onTogglePassphraseVisibility,
    required this.onPasteKey,
    required this.onImportKeyFile,
    required this.onGenerateKey,
    required this.onViewPublicKey,
    required this.onAddHardwareKey,
    required this.onRenameHardwareKey,
    required this.onRemoveHardwareKey,
    required this.onViewHardwareKeyPublicKey,
    required this.onSelectOpenKeychainKey,
    required this.onClearOpenKeychainKey,
    required this.onForwardAgentChanged,
    required this.onExternalAuthOfferKeyChanged,
    super.key,
  });

  final SshAuthMethod authMethod;
  final TextEditingController passwordController;
  final TextEditingController privateKeyController;
  final TextEditingController passphraseController;
  final bool showPassword;
  final bool showPassphrase;
  final bool forwardAgent;
  final bool externalAuthOfferKey;
  final SshKeyInspection? keyInspection;
  final List<HardwareKeyEntry> hardwareKeys;
  final Map<String, SshKeyInspection> hardwareKeyInspections;
  final String? hardwareKeysError;
  final String openKeychainKeyDescription;
  final String openKeychainSshPublicKey;
  final bool openKeychainAvailable;
  final bool openKeychainLoading;
  final String? openKeychainError;
  final FormFieldValidator<String> requiredValidator;
  final FormFieldValidator<String> keyMaterialValidator;
  final ValueChanged<SshAuthMethod> onAuthMethodChanged;
  final VoidCallback onTogglePasswordVisibility;
  final VoidCallback onTogglePassphraseVisibility;
  final VoidCallback onPasteKey;
  final VoidCallback onImportKeyFile;
  final VoidCallback onGenerateKey;
  final VoidCallback onViewPublicKey;
  final VoidCallback onAddHardwareKey;
  final ValueChanged<HardwareKeyEntry> onRenameHardwareKey;
  final ValueChanged<HardwareKeyEntry> onRemoveHardwareKey;
  final ValueChanged<HardwareKeyEntry> onViewHardwareKeyPublicKey;
  final VoidCallback onSelectOpenKeychainKey;
  final VoidCallback onClearOpenKeychainKey;
  final ValueChanged<bool> onForwardAgentChanged;
  final ValueChanged<bool> onExternalAuthOfferKeyChanged;

  @override
  Widget build(BuildContext context) {
    return HostFormSectionCard(
      icon: Icons.lock_outline_rounded,
      title: 'Authentication',
      caption: 'Credentials are stored in platform secure storage.',
      children: [
        AuthMethodPicker(value: authMethod, onChanged: onAuthMethodChanged),
        const SizedBox(height: 14),
        if (authMethod == SshAuthMethod.external) ...[
          AuthExplainer(method: authMethod),
          const SizedBox(height: 10),
          Material(
            color: Colors.transparent,
            child: SwitchListTile(
              contentPadding: EdgeInsets.zero,
              title: const Text('Offer temporary public key'),
              subtitle: const Text(
                'Helps servers that authenticate externally but still expect '
                'a public-key login attempt.',
              ),
              value: externalAuthOfferKey,
              onChanged: onExternalAuthOfferKeyChanged,
            ),
          ),
        ],
        if (authMethod == SshAuthMethod.password)
          TextFormField(
            controller: passwordController,
            decoration: InputDecoration(
              labelText: 'Password',
              helperText: 'Use this for password-only SSH login.',
              helperMaxLines: 2,
              prefixIcon: const Icon(Icons.key_outlined),
              suffixIcon: IconButton(
                tooltip: showPassword ? 'Hide' : 'Show',
                icon: Icon(
                  showPassword
                      ? Icons.visibility_off_outlined
                      : Icons.visibility_outlined,
                ),
                onPressed: onTogglePasswordVisibility,
              ),
            ),
            obscureText: !showPassword,
            validator: authMethod == SshAuthMethod.password
                ? requiredValidator
                : null,
          ),
        if (authMethod == SshAuthMethod.hardwareKey) ...[
          AuthExplainer(method: authMethod),
          const SizedBox(height: 16),
          HardwareKeyList(
            entries: hardwareKeys,
            inspections: hardwareKeyInspections,
            errorText: hardwareKeysError,
            onAdd: onAddHardwareKey,
            onRename: onRenameHardwareKey,
            onRemove: onRemoveHardwareKey,
            onViewPublicKey: onViewHardwareKeyPublicKey,
          ),
        ],
        if (authMethod == SshAuthMethod.openKeychain) ...[
          AuthExplainer(method: authMethod),
          const SizedBox(height: 16),
          OpenKeychainKeyPanel(
            description: openKeychainKeyDescription,
            sshPublicKey: openKeychainSshPublicKey,
            available: openKeychainAvailable,
            loading: openKeychainLoading,
            errorText: openKeychainError,
            onSelect: onSelectOpenKeychainKey,
            onClear: onClearOpenKeychainKey,
          ),
        ],
        if (authMethod == SshAuthMethod.privateKey) ...[
          AuthExplainer(method: authMethod),
          const SizedBox(height: 16),
          KeySourceActions(
            onImportFile: onImportKeyFile,
            onPaste: onPasteKey,
            onGenerate: onGenerateKey,
          ),
          const SizedBox(height: 14),
          TextFormField(
            controller: privateKeyController,
            decoration: const InputDecoration(
              labelText: 'Private key',
              helperText: 'Import, paste, or generate a key.',
              helperMaxLines: 2,
              alignLabelWithHint: true,
              prefixIcon: Padding(
                padding: EdgeInsets.only(top: 12),
                child: Icon(Icons.vpn_key_outlined),
              ),
            ),
            minLines: 5,
            maxLines: 9,
            style: const TextStyle(fontFamily: 'monospace', fontSize: 12.5),
            validator: keyMaterialValidator,
          ),
          if (keyInspection != null) ...[
            const SizedBox(height: 12),
            SshKeySummary(
              inspection: keyInspection!,
              onViewPublicKey: onViewPublicKey,
            ),
          ],
          const SizedBox(height: 16),
          TextFormField(
            controller: passphraseController,
            decoration: InputDecoration(
              labelText: 'Key passphrase',
              helperText: 'Leave empty for an unencrypted key.',
              helperMaxLines: 2,
              prefixIcon: const Icon(Icons.shield_outlined),
              suffixIcon: IconButton(
                tooltip: showPassphrase ? 'Hide' : 'Show',
                icon: Icon(
                  showPassphrase
                      ? Icons.visibility_off_outlined
                      : Icons.visibility_outlined,
                ),
                onPressed: onTogglePassphraseVisibility,
              ),
            ),
            obscureText: !showPassphrase,
          ),
        ],
        if (authMethod == SshAuthMethod.privateKey ||
            authMethod == SshAuthMethod.hardwareKey ||
            authMethod == SshAuthMethod.openKeychain) ...[
          const SizedBox(height: 10),
          Material(
            color: Colors.transparent,
            child: SwitchListTile(
              contentPadding: EdgeInsets.zero,
              title: const Text('Forward SSH agent'),
              subtitle: const Text(
                'Let hosts you connect to use this key to authenticate '
                'onward. Hardware-backed keys may prompt on each use.',
              ),
              value: forwardAgent,
              onChanged: onForwardAgentChanged,
            ),
          ),
        ],
      ],
    );
  }
}

class OpenKeychainKeyPanel extends StatelessWidget {
  const OpenKeychainKeyPanel({
    required this.description,
    required this.sshPublicKey,
    required this.available,
    required this.loading,
    required this.errorText,
    required this.onSelect,
    required this.onClear,
    super.key,
  });

  final String description;
  final String sshPublicKey;
  final bool available;
  final bool loading;
  final String? errorText;
  final VoidCallback onSelect;
  final VoidCallback onClear;

  bool get _hasKey => description.trim().isNotEmpty;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final colorScheme = theme.colorScheme;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Container(
          padding: const EdgeInsets.all(12),
          decoration: BoxDecoration(
            color: Color.alphaBlend(
              colorScheme.secondary.withValues(alpha: 0.08),
              colorScheme.surface,
            ),
            borderRadius: BorderRadius.circular(12),
            border: Border.all(color: colorScheme.outlineVariant),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  Icon(
                    available ? Icons.android_rounded : Icons.block_rounded,
                    size: 18,
                    color: available ? colorScheme.primary : colorScheme.error,
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(
                      available
                          ? 'Android OpenKeychain is available.'
                          : 'OpenKeychain SSH auth is unavailable on this device.',
                      style: theme.textTheme.bodyMedium?.copyWith(
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 6),
              Text(
                'Select the OpenPGP/YubiKey SSH key from Android OpenKeychain. '
                'Conduit stores the key selection and requests the SSH public '
                'key when connecting.',
                style: theme.textTheme.bodySmall?.copyWith(
                  color: colorScheme.onSurfaceVariant,
                  height: 1.25,
                ),
              ),
            ],
          ),
        ),
        if (_hasKey) ...[
          const SizedBox(height: 12),
          _OpenKeychainSelectedKey(
            description: description,
            sshPublicKey: sshPublicKey,
          ),
        ],
        if (errorText != null) ...[
          const SizedBox(height: 10),
          Text(
            errorText!,
            style: theme.textTheme.bodySmall?.copyWith(
              color: colorScheme.error,
            ),
          ),
        ],
        const SizedBox(height: 12),
        Row(
          children: [
            Expanded(
              child: OutlinedButton.icon(
                onPressed: available && !loading ? onSelect : null,
                icon: loading
                    ? const SizedBox(
                        width: 16,
                        height: 16,
                        child: CircularProgressIndicator(strokeWidth: 2),
                      )
                    : const Icon(Icons.key_rounded, size: 18),
                label: Text(_hasKey ? 'Change key' : 'Select key'),
              ),
            ),
            if (_hasKey) ...[
              const SizedBox(width: 8),
              TextButton.icon(
                onPressed: loading ? null : onClear,
                icon: const Icon(Icons.clear_rounded, size: 18),
                label: const Text('Clear'),
              ),
            ],
          ],
        ),
      ],
    );
  }
}

class _OpenKeychainSelectedKey extends StatelessWidget {
  const _OpenKeychainSelectedKey({
    required this.description,
    required this.sshPublicKey,
  });

  final String description;
  final String sshPublicKey;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final colorScheme = theme.colorScheme;
    final summary = _summarizeOpenSshPublicKey(sshPublicKey);
    return Container(
      padding: const EdgeInsets.fromLTRB(12, 12, 12, 8),
      decoration: BoxDecoration(
        color: Color.alphaBlend(
          colorScheme.primary.withValues(alpha: 0.07),
          colorScheme.surface,
        ),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: colorScheme.outlineVariant),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Icon(
                Icons.verified_user_rounded,
                size: 18,
                color: colorScheme.primary,
              ),
              const SizedBox(width: 8),
              Expanded(
                child: Text(
                  description,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: theme.textTheme.bodyMedium?.copyWith(
                    fontWeight: FontWeight.w700,
                  ),
                ),
              ),
              const SizedBox(width: 8),
              if (sshPublicKey.trim().isNotEmpty)
                Text(
                  summary.algorithm,
                  style: theme.textTheme.labelSmall?.copyWith(
                    color: colorScheme.onSurfaceVariant,
                  ),
                ),
            ],
          ),
          if (summary.comment.isNotEmpty) ...[
            const SizedBox(height: 4),
            Text(
              summary.comment,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: theme.textTheme.labelSmall?.copyWith(
                color: colorScheme.onSurfaceVariant,
              ),
            ),
          ],
          const SizedBox(height: 6),
          Text(
            sshPublicKey.trim().isEmpty
                ? 'SSH public key will be requested when connecting.'
                : sshPublicKey,
            maxLines: 2,
            overflow: TextOverflow.ellipsis,
            style: theme.textTheme.bodySmall?.copyWith(
              fontFamily: sshPublicKey.trim().isEmpty ? null : 'monospace',
              color: colorScheme.onSurfaceVariant,
            ),
          ),
        ],
      ),
    );
  }
}

({String algorithm, String comment}) _summarizeOpenSshPublicKey(String value) {
  final parts = value.trim().split(RegExp(r'\s+'));
  final rawAlgorithm = parts.isEmpty ? '' : parts.first;
  final algorithm = switch (rawAlgorithm) {
    'ssh-ed25519' => 'Ed25519',
    'ssh-rsa' => 'RSA',
    final String text when text.startsWith('ecdsa-sha2-') => 'ECDSA',
    final String text when text.isNotEmpty => text,
    _ => 'SSH key',
  };
  final comment = parts.length > 2 ? parts.skip(2).join(' ') : '';
  return (algorithm: algorithm, comment: comment);
}

class HostAdvancedSection extends StatelessWidget {
  const HostAdvancedSection({
    required this.tags,
    required this.tagController,
    required this.tagFocusNode,
    required this.timeoutController,
    required this.moshLocaleController,
    required this.moshPortsController,
    required this.tmuxSessionNameController,
    required this.tmuxStartDirectoryController,
    required this.useMosh,
    required this.predictiveEchoEnabled,
    required this.startTmuxOnConnect,
    required this.tmuxPrefixKey,
    required this.timeoutValidator,
    required this.moshPortsValidator,
    required this.onAddTag,
    required this.onRemoveTag,
    required this.onUseMoshChanged,
    required this.onPredictiveEchoChanged,
    required this.onStartTmuxOnConnectChanged,
    required this.onTmuxPrefixKeyChanged,
    super.key,
  });

  final List<String> tags;
  final TextEditingController tagController;
  final FocusNode tagFocusNode;
  final TextEditingController timeoutController;
  final TextEditingController moshLocaleController;
  final TextEditingController moshPortsController;
  final TextEditingController tmuxSessionNameController;
  final TextEditingController tmuxStartDirectoryController;
  final bool useMosh;
  final bool predictiveEchoEnabled;
  final bool startTmuxOnConnect;
  final TmuxPrefixKey tmuxPrefixKey;
  final FormFieldValidator<String> timeoutValidator;
  final FormFieldValidator<String> moshPortsValidator;
  final ValueChanged<String> onAddTag;
  final ValueChanged<String> onRemoveTag;
  final ValueChanged<bool> onUseMoshChanged;
  final ValueChanged<bool> onPredictiveEchoChanged;
  final ValueChanged<bool> onStartTmuxOnConnectChanged;
  final ValueChanged<TmuxPrefixKey> onTmuxPrefixKeyChanged;

  @override
  Widget build(BuildContext context) {
    return HostFormSectionCard(
      icon: Icons.tune_rounded,
      title: 'Advanced',
      caption: 'Optional tagging and connection timing.',
      children: [
        TagEditor(
          tags: tags,
          controller: tagController,
          focusNode: tagFocusNode,
          onAdd: onAddTag,
          onRemove: onRemoveTag,
        ),
        const SizedBox(height: 12),
        TextFormField(
          controller: timeoutController,
          decoration: const InputDecoration(
            labelText: 'Connection timeout',
            suffixText: 'sec',
            prefixIcon: Icon(Icons.timer_outlined),
          ),
          keyboardType: TextInputType.number,
          inputFormatters: [FilteringTextInputFormatter.digitsOnly],
          validator: timeoutValidator,
        ),
        const SizedBox(height: 4),
        Material(
          color: Colors.transparent,
          child: SwitchListTile(
            contentPadding: EdgeInsets.zero,
            title: const Text('Connect with Mosh'),
            subtitle: const Text(
              'Roaming UDP session over SSH. Requires mosh-server on the '
              'host and open UDP ports.',
            ),
            value: useMosh,
            onChanged: onUseMoshChanged,
          ),
        ),
        if (useMosh) ...[
          const SizedBox(height: 16),
          TextFormField(
            controller: moshLocaleController,
            decoration: const InputDecoration(
              labelText: 'Mosh locale',
              helperText: 'Must be a UTF-8 locale installed on the host.',
              helperMaxLines: 2,
              prefixIcon: Icon(Icons.language_outlined),
            ),
            autocorrect: false,
            enableSuggestions: false,
            textInputAction: TextInputAction.next,
          ),
          const SizedBox(height: 16),
          TextFormField(
            controller: moshPortsController,
            decoration: const InputDecoration(
              labelText: 'Mosh UDP ports',
              helperText:
                  'Port or range like 60000:61000. Empty uses 60001:60999.',
              helperMaxLines: 2,
              errorMaxLines: 2,
              prefixIcon: Icon(Icons.settings_ethernet_rounded),
            ),
            inputFormatters: [
              FilteringTextInputFormatter.allow(RegExp(r'[0-9:]')),
            ],
            validator: moshPortsValidator,
            autocorrect: false,
            enableSuggestions: false,
            textInputAction: TextInputAction.next,
          ),
          const SizedBox(height: 16),
          Material(
            color: Colors.transparent,
            child: SwitchListTile(
              contentPadding: EdgeInsets.zero,
              title: const Text('Predictive echo (experimental)'),
              subtitle: const Text(
                'Show local input previews on laggy Mosh sessions.',
              ),
              value: predictiveEchoEnabled,
              onChanged: onPredictiveEchoChanged,
            ),
          ),
        ],
        const SizedBox(height: 16),
        Material(
          color: Colors.transparent,
          child: SwitchListTile(
            contentPadding: EdgeInsets.zero,
            title: const Text('Start tmux on connect'),
            subtitle: const Text(
              'Attach to the named tmux session, or create it if needed.',
            ),
            value: startTmuxOnConnect,
            onChanged: onStartTmuxOnConnectChanged,
          ),
        ),
        if (startTmuxOnConnect) ...[
          const SizedBox(height: 16),
          TextFormField(
            controller: tmuxSessionNameController,
            decoration: const InputDecoration(
              labelText: 'Tmux session name',
              hintText: defaultTmuxSessionName,
              helperText: 'Conduit attaches to this session, or creates it.',
              helperMaxLines: 2,
              prefixIcon: Icon(Icons.view_stream_outlined),
            ),
            autocorrect: false,
            enableSuggestions: false,
            textInputAction: TextInputAction.next,
          ),
          const SizedBox(height: 16),
          TextFormField(
            controller: tmuxStartDirectoryController,
            decoration: const InputDecoration(
              labelText: 'Tmux start directory',
              hintText: '~/projects',
              helperText:
                  'Used when a new tmux session is created. An existing tmux '
                  'session keeps its directory.',
              helperMaxLines: 2,
              prefixIcon: Icon(Icons.folder_outlined),
            ),
            autocorrect: false,
            enableSuggestions: false,
            textInputAction: TextInputAction.next,
          ),
        ],
        const SizedBox(height: 12),
        DropdownButtonFormField<TmuxPrefixKey>(
          initialValue: tmuxPrefixKey,
          decoration: const InputDecoration(
            labelText: 'Tmux prefix',
            helperText: 'Used by the Tmux and Tmux+ key-row buttons.',
            helperMaxLines: 2,
            prefixIcon: Icon(Icons.keyboard_command_key_rounded),
          ),
          items: [
            for (final key in TmuxPrefixKey.values)
              DropdownMenuItem(value: key, child: Text(key.label)),
          ],
          onChanged: (value) {
            if (value != null) {
              onTmuxPrefixKeyChanged(value);
            }
          },
        ),
      ],
    );
  }
}
