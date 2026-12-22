import 'package:material_ui/material_ui.dart';

/// Asks for the Safeguard password for one login. The password is returned
/// to the caller and never stored.
class SafeguardPasswordDialog extends StatefulWidget {
  final String username;

  const SafeguardPasswordDialog({super.key, required this.username});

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
    if (_controller.text.isNotEmpty) {
      Navigator.of(context).pop(_controller.text);
    }
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      title: const Text('Safeguard login'),
      content: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text('Enter the Safeguard password for ${widget.username}.'),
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
          child: const Text('Log in'),
        ),
      ],
    );
  }
}

