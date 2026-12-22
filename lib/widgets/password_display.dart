import 'package:material_ui/material_ui.dart';

/// Helpers for showing passwords and account details in the vault.

String maskPassword(String password) {
  if (password.isEmpty) return '';
  return '•' * password.length;
}

String formatDateTime(DateTime date) {
  // Format: "March 24, 2026 at 5:00 PM"
  return '${date.year}-${date.month.toString().padLeft(2, '0')}-${date.day.toString().padLeft(2, '0')} at ${date.hour.toString().padLeft(2, '0')}:${date.minute.toString().padLeft(2, '0')}';
}

List<TextSpan> buildColoredPasswordSpans(String password) {
  final List<TextSpan> spans = [];
  const specialChars = '!@#\$%^&*()_+-=[]{}:;<>,.?/\\|`~"\'';

  for (int i = 0; i < password.length; i++) {
    final char = password[i];
    Color charColor;

    // Determine color based on character type
    if (RegExp(r'^[0-9]$').hasMatch(char)) {
      // Numbers: orange
      charColor = Colors.orange;
    } else if (RegExp(r'^[A-Z]$').hasMatch(char)) {
      // Upper case: black
      charColor = Colors.black;
    } else if (RegExp(r'^[a-z]$').hasMatch(char)) {
      // Lower case: red
      charColor = Colors.red;
    } else if (specialChars.contains(char)) {
      // Special characters: blue
      charColor = Colors.blue;
    } else {
      // Unknown (spaces, etc): grey
      charColor = Colors.grey;
    }

    spans.add(
      TextSpan(
        text: char,
        style: TextStyle(
          color: charColor,
          fontSize: 13,
          fontWeight: FontWeight.bold,
          fontFamily: 'monospace',
        ),
      ),
    );
  }

  return spans;
}

Widget buildColorLegendItem(String label, Color color) {
  return Row(
    mainAxisSize: MainAxisSize.min,
    children: [
      Container(
        width: 12,
        height: 12,
        decoration: BoxDecoration(
          color: color,
          borderRadius: BorderRadius.circular(2),
        ),
      ),
      const SizedBox(width: 4),
      Text(
        label,
        style: const TextStyle(fontSize: 10, fontWeight: FontWeight.w500),
        maxLines: 1,
        overflow: TextOverflow.ellipsis,
      ),
    ],
  );
}

