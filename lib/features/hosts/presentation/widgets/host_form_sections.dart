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

class HostPortForwardSection extends StatelessWidget {
  const HostPortForwardSection({
    required this.rules,
    required this.onAdd,
    required this.onEdit,
    required this.onDelete,
    required this.onEnabledChanged,
    super.key,
  });

  final List<PortForwardRule> rules;
  final VoidCallback onAdd;
  final ValueChanged<PortForwardRule> onEdit;
  final ValueChanged<PortForwardRule> onDelete;
  final void Function(PortForwardRule rule, bool enabled) onEnabledChanged;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final colorScheme = theme.colorScheme;
    return HostFormSectionCard(
      icon: Icons.route_rounded,
      title: 'Port forwards',
      caption: 'Persistent SSH tunnels opened with this host.',
      children: [
        Text(
          'Add local, remote, or SOCKS rules that should be remembered for '
          'this machine.',
          style: theme.textTheme.bodySmall?.copyWith(
            color: colorScheme.onSurfaceVariant,
            height: 1.25,
          ),
        ),
        const SizedBox(height: 12),
        if (rules.isEmpty)
          _PortForwardEmptyState()
        else
          for (var index = 0; index < rules.length; index++) ...[
            if (index > 0) const SizedBox(height: 8),
            _PortForwardRuleCard(
              rule: rules[index],
              onEdit: () => onEdit(rules[index]),
              onDelete: () => onDelete(rules[index]),
              onEnabledChanged: (enabled) =>
                  onEnabledChanged(rules[index], enabled),
            ),
          ],
        const SizedBox(height: 12),
        SizedBox(
          width: double.infinity,
          child: OutlinedButton.icon(
            onPressed: onAdd,
            icon: const Icon(Icons.add_rounded, size: 18),
            label: const Text('Add port forward'),
          ),
        ),
      ],
    );
  }
}

Future<PortForwardRule?> showHostPortForwardRuleDialog({
  required BuildContext context,
  required PortForwardRule defaults,
  PortForwardRule? initialRule,
}) {
  return showDialog<PortForwardRule>(
    context: context,
    builder: (context) => _PortForwardRuleDialog(
      initialRule: initialRule ?? defaults,
      editing: initialRule != null,
    ),
  );
}

class _PortForwardEmptyState extends StatelessWidget {
  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final colorScheme = theme.colorScheme;
    return Container(
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: colorScheme.surfaceContainerHigh,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: colorScheme.outlineVariant),
      ),
      child: Row(
        children: [
          Icon(
            Icons.alt_route_rounded,
            size: 18,
            color: colorScheme.onSurfaceVariant,
          ),
          const SizedBox(width: 10),
          Expanded(
            child: Text(
              'No persistent port forwards yet.',
              style: theme.textTheme.bodySmall?.copyWith(
                color: colorScheme.onSurfaceVariant,
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _PortForwardRuleCard extends StatelessWidget {
  const _PortForwardRuleCard({
    required this.rule,
    required this.onEdit,
    required this.onDelete,
    required this.onEnabledChanged,
  });

  final PortForwardRule rule;
  final VoidCallback onEdit;
  final VoidCallback onDelete;
  final ValueChanged<bool> onEnabledChanged;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final colorScheme = theme.colorScheme;
    return Container(
      padding: const EdgeInsets.fromLTRB(12, 10, 8, 10),
      decoration: BoxDecoration(
        color: rule.enabled
            ? Color.alphaBlend(
                colorScheme.primary.withValues(alpha: 0.06),
                colorScheme.surface,
              )
            : colorScheme.surfaceContainerHigh,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: colorScheme.outlineVariant),
      ),
      child: Row(
        children: [
          Container(
            width: 32,
            height: 32,
            alignment: Alignment.center,
            decoration: BoxDecoration(
              color: Color.alphaBlend(
                colorScheme.primary.withValues(alpha: 0.12),
                colorScheme.surface,
              ),
              borderRadius: BorderRadius.circular(9),
            ),
            child: Icon(
              _portForwardModeIcon(rule.mode),
              size: 17,
              color: colorScheme.primary,
            ),
          ),
          const SizedBox(width: 10),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  _portForwardRuleTitle(rule),
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: theme.textTheme.bodyMedium?.copyWith(
                    fontWeight: FontWeight.w700,
                  ),
                ),
                const SizedBox(height: 2),
                Text(
                  _portForwardEndpointSummary(rule),
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: colorScheme.onSurfaceVariant,
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(width: 6),
          Switch(value: rule.enabled, onChanged: onEnabledChanged),
          IconButton(
            tooltip: 'Edit port forward',
            icon: const Icon(Icons.edit_outlined),
            onPressed: onEdit,
          ),
          IconButton(
            tooltip: 'Delete port forward',
            icon: const Icon(Icons.delete_outline_rounded),
            onPressed: onDelete,
          ),
        ],
      ),
    );
  }
}

class _PortForwardRuleDialog extends StatefulWidget {
  const _PortForwardRuleDialog({
    required this.initialRule,
    required this.editing,
  });

  final PortForwardRule initialRule;
  final bool editing;

  @override
  State<_PortForwardRuleDialog> createState() => _PortForwardRuleDialogState();
}

class _PortForwardRuleDialogState extends State<_PortForwardRuleDialog> {
  final _formKey = GlobalKey<FormState>();
  late final TextEditingController _nameController;
  late final TextEditingController _bindHostController;
  late final TextEditingController _bindPortController;
  late final TextEditingController _destinationHostController;
  late final TextEditingController _destinationPortController;
  late PortForwardMode _mode;
  late bool _enabled;

  bool get _usesDestination => _mode != PortForwardMode.dynamic;

  @override
  void initState() {
    super.initState();
    final rule = widget.initialRule;
    _mode = rule.mode;
    _enabled = rule.enabled;
    _nameController = TextEditingController(text: rule.name);
    _bindHostController = TextEditingController(text: rule.bindHost)
      ..addListener(_refreshExposureWarning);
    _bindPortController = TextEditingController(text: rule.bindPort.toString());
    _destinationHostController = TextEditingController(
      text: rule.destinationHost,
    );
    _destinationPortController = TextEditingController(
      text: rule.destinationPort?.toString() ?? '',
    );
  }

  @override
  void dispose() {
    _nameController.dispose();
    _bindHostController.dispose();
    _bindPortController.dispose();
    _destinationHostController.dispose();
    _destinationPortController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final colorScheme = theme.colorScheme;
    final showsExposureWarning = _bindHostExposesNetwork(
      _bindHostController.text,
    );
    return AlertDialog(
      title: Text(widget.editing ? 'Edit port forward' : 'Add port forward'),
      content: Form(
        key: _formKey,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              DropdownButtonFormField<PortForwardMode>(
                initialValue: _mode,
                decoration: const InputDecoration(
                  labelText: 'Mode',
                  prefixIcon: Icon(Icons.alt_route_rounded),
                ),
                items: const [
                  DropdownMenuItem(
                    value: PortForwardMode.local,
                    child: Text('Local'),
                  ),
                  DropdownMenuItem(
                    value: PortForwardMode.remote,
                    child: Text('Remote'),
                  ),
                  DropdownMenuItem(
                    value: PortForwardMode.dynamic,
                    child: Text('SOCKS'),
                  ),
                ],
                onChanged: (mode) {
                  if (mode == null) return;
                  setState(() {
                    _mode = mode;
                    if (mode == PortForwardMode.remote) {
                      _destinationHostController.text = 'localhost';
                      _destinationPortController.text = '22';
                    } else if (mode == PortForwardMode.dynamic) {
                      _bindPortController.text = '1080';
                    }
                  });
                },
              ),
              const SizedBox(height: 12),
              TextFormField(
                controller: _nameController,
                decoration: const InputDecoration(
                  labelText: 'Name',
                  hintText: 'Optional label',
                  prefixIcon: Icon(Icons.label_outline_rounded),
                ),
                textInputAction: TextInputAction.next,
              ),
              const SizedBox(height: 12),
              TextFormField(
                controller: _bindHostController,
                decoration: const InputDecoration(
                  labelText: 'Bind host',
                  hintText: '127.0.0.1',
                  prefixIcon: Icon(Icons.public_rounded),
                ),
                autocorrect: false,
                enableSuggestions: false,
                textInputAction: TextInputAction.next,
                validator: _required,
              ),
              if (showsExposureWarning) ...[
                const SizedBox(height: 6),
                Text(
                  'Binding to this address can expose the forwarded service '
                  'to other machines.',
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: colorScheme.error,
                    height: 1.25,
                  ),
                ),
              ],
              const SizedBox(height: 12),
              TextFormField(
                controller: _bindPortController,
                decoration: const InputDecoration(
                  labelText: 'Bind port',
                  hintText: '8080',
                  prefixIcon: Icon(Icons.numbers_rounded),
                ),
                keyboardType: TextInputType.number,
                inputFormatters: [FilteringTextInputFormatter.digitsOnly],
                textInputAction: _usesDestination
                    ? TextInputAction.next
                    : TextInputAction.done,
                validator: _port,
              ),
              if (_usesDestination) ...[
                const SizedBox(height: 12),
                TextFormField(
                  controller: _destinationHostController,
                  decoration: const InputDecoration(
                    labelText: 'Destination host',
                    hintText: 'localhost',
                    prefixIcon: Icon(Icons.lan_outlined),
                  ),
                  autocorrect: false,
                  enableSuggestions: false,
                  textInputAction: TextInputAction.next,
                  validator: _required,
                ),
                const SizedBox(height: 12),
                TextFormField(
                  controller: _destinationPortController,
                  decoration: const InputDecoration(
                    labelText: 'Destination port',
                    hintText: '22',
                    prefixIcon: Icon(Icons.numbers_outlined),
                  ),
                  keyboardType: TextInputType.number,
                  inputFormatters: [FilteringTextInputFormatter.digitsOnly],
                  textInputAction: TextInputAction.done,
                  validator: _port,
                ),
              ] else ...[
                const SizedBox(height: 8),
                Text(
                  'SOCKS forwards route each request dynamically, so no '
                  'destination host or port is needed.',
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: colorScheme.onSurfaceVariant,
                    height: 1.25,
                  ),
                ),
              ],
              const SizedBox(height: 4),
              SwitchListTile(
                contentPadding: EdgeInsets.zero,
                title: const Text('Enabled'),
                subtitle: const Text('Open this rule when connecting.'),
                value: _enabled,
                onChanged: (enabled) => setState(() => _enabled = enabled),
              ),
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: const Text('Cancel'),
        ),
        FilledButton(onPressed: _save, child: const Text('Save rule')),
      ],
    );
  }

  void _refreshExposureWarning() {
    if (mounted) setState(() {});
  }

  void _save() {
    if (!_formKey.currentState!.validate()) return;
    Navigator.of(context).pop(
      PortForwardRule(
        id: widget.initialRule.id,
        name: _nameController.text.trim(),
        mode: _mode,
        enabled: _enabled,
        bindHost: _bindHostController.text.trim(),
        bindPort: int.parse(_bindPortController.text),
        destinationHost: _usesDestination
            ? _destinationHostController.text.trim()
            : '',
        destinationPort: _usesDestination
            ? int.parse(_destinationPortController.text)
            : null,
      ),
    );
  }

  String? _required(String? value) {
    if (value == null || value.trim().isEmpty) return 'Required';
    return null;
  }

  String? _port(String? value) {
    final port = int.tryParse(value ?? '');
    if (port == null || port < 1 || port > 65535) return '1-65535';
    return null;
  }
}

String _portForwardRuleTitle(PortForwardRule rule) {
  final name = rule.name.trim();
  final mode = _portForwardModeLabel(rule.mode);
  return name.isEmpty ? mode : '$name • $mode';
}

String _portForwardEndpointSummary(PortForwardRule rule) {
  final bind = '${rule.bindHost}:${rule.bindPort}';
  return switch (rule.mode) {
    PortForwardMode.local =>
      '$bind -> ${rule.destinationHost}:${rule.destinationPort}',
    PortForwardMode.remote =>
      '$bind <- ${rule.destinationHost}:${rule.destinationPort}',
    PortForwardMode.dynamic => 'SOCKS on $bind',
  };
}

String _portForwardModeLabel(PortForwardMode mode) {
  return switch (mode) {
    PortForwardMode.local => 'Local',
    PortForwardMode.remote => 'Remote',
    PortForwardMode.dynamic => 'SOCKS',
  };
}

IconData _portForwardModeIcon(PortForwardMode mode) {
  return switch (mode) {
    PortForwardMode.local => Icons.call_made_rounded,
    PortForwardMode.remote => Icons.call_received_rounded,
    PortForwardMode.dynamic => Icons.hub_outlined,
  };
}

bool _bindHostExposesNetwork(String value) {
  final normalized = value.trim().toLowerCase();
  if (normalized.isEmpty) return false;
  return normalized != 'localhost' &&
      normalized != '127.0.0.1' &&
      normalized != '::1';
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
