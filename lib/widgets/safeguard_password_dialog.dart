import 'package:material_ui/material_ui.dart';

/// Asks for a password: by default the Safeguard password for one login.
/// The password is returned to the caller and never stored.
class SafeguardPasswordDialog extends StatefulWidget {
  final String username;
  final String title;

  /// Defaults to asking for the Safeguard password of [username].
  final String? message;
  final String submitLabel;

  /// Whether an empty password may be submitted (e.g. a PFX file without one).
  final bool allowEmpty;

  const SafeguardPasswordDialog({
    super.key,
    required this.username,
    this.title = 'Safeguard login',
    this.message,
    this.submitLabel = 'Log in',
    this.allowEmpty = false,
  });

  @override
  State<SafeguardPasswordDialog> createState() => _SafeguardPasswordDialogState();
}

class _SafeguardPasswordDialogState extends State<SafeguardPasswordDialog> {
  final _controller = TextEditingController();

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  void _submit() {
    if (widget.allowEmpty || _controller.text.isNotEmpty) {
      Navigator.of(context).pop(_controller.text);
    }
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      title: Text(widget.title),
      content: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(widget.message ?? 'Enter the Safeguard password for ${widget.username}.'),
          const SizedBox(height: 16),
          TextField(
            controller: _controller,
            obscureText: true,
            autofocus: true,
            decoration: const InputDecoration(
              border: OutlineInputBorder(),
              labelText: 'Password',
              prefixIcon: Icon(Icons.lock),
            ),
            onSubmitted: (_) => _submit(),
          ),
        ],
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: const Text('Cancel'),
        ),
        ElevatedButton(
          onPressed: _submit,
          child: Text(widget.submitLabel),
        ),
      ],
    );
  }
}

