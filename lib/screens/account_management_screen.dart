import 'dart:convert';
import 'package:material_ui/material_ui.dart';
import 'package:image_picker/image_picker.dart';
import '../models/user.dart';
import '../services/user_auth_service.dart';
import '../services/database_service.dart';
import '../services/certificate_service.dart';
import '../services/configuration_manager.dart';
import '../services/biometric_auth_service.dart';
import '../services/avatar_service.dart';
import '../services/data_encryption_service.dart';
import 'change_password_screen.dart';
import 'package:sgpwmobile/utils/app_log.dart';

class AccountManagementScreen extends StatefulWidget {
  final String currentUsername;
  final VoidCallback onLogout;
  final Function(User)? onUserSwitched;

  const AccountManagementScreen({
    super.key,
    required this.currentUsername,
    required this.onLogout,
    this.onUserSwitched,
  });

  @override
  State<AccountManagementScreen> createState() =>
      _AccountManagementScreenState();
}

class _AccountManagementScreenState extends State<AccountManagementScreen> {
  late UserAuthService _userAuthService;
  late DatabaseService _databaseService;
  late CertificateService _certificateService;
  late ConfigurationManager _configManager;
  late BiometricAuthService _biometricAuthService;
  late AvatarService _avatarService;

  List<User> _users = [];
  User? _currentUser;
  bool _isLoading = true;
  bool _isDeleting = false;
  bool _isTogglingBiometric = false;
  String? _errorMessage;
  String? _avatarBase64;
  /// Avatars of the other registered users, by username, for the list.
  Map<String, String> _userAvatars = {};

  @override
  void initState() {
    super.initState();
    _initializeServices();
    _loadUsers();
    _loadAvatar();
  }

  void _initializeServices() {
    _databaseService = DatabaseService();
    _userAuthService = UserAuthService(databaseService: _databaseService);
    _certificateService = CertificateService();
    _configManager = ConfigurationManager();
    _biometricAuthService = BiometricAuthService(databaseService: _databaseService);
    _avatarService = AvatarService();
  }

  Future<void> _loadUsers() async {
    try {
      var currentUser = await _userAuthService.getUser(widget.currentUsername);
      if (currentUser == null) {
        // User not found in database, create a new user profile
        currentUser = User(
          username: widget.currentUsername,
          passwordHash: '',
          biometricEnabled: false,
          createdAt: DateTime.now(),
        );
        appLog('[ACCOUNT_MGMT] Created new user profile for ${widget.currentUsername}');
      }

      // All local users, so the list offers "Switch User" for the others.
      // If listing fails, still show the current user.
      var users = <User>[];
      try {
        users = await _userAuthService.getAllUsers();
      } catch (e) {
        appLog('[ACCOUNT_MGMT] Could not list local users: $e');
      }
      users.removeWhere((u) => u.username == currentUser!.username);
      users.insert(0, currentUser);

      // Avatars of the other users; the current user's is _avatarBase64.
      final avatars = <String, String>{};
      for (final u in users) {
        if (u.username == currentUser.username) continue;
        final avatar = await _avatarService.getAvatar(u.username);
        if (avatar != null && avatar.isNotEmpty) avatars[u.username] = avatar;
      }

      if (!mounted) return;
      setState(() {
        _users = users;
        _userAvatars = avatars;
        _currentUser = currentUser;
        _isLoading = false;
      });
      appLog('[ACCOUNT_MGMT] Loaded ${users.length} local user(s)');
    } catch (e) {
      setState(() {
        _errorMessage = 'Failed to load user: ${e.toString()}';
        _isLoading = false;
      });
      appLog('[ACCOUNT_MGMT] Error loading user: $e');
    }
  }

  Future<void> _toggleBiometric(bool enabled) async {
    if (_currentUser == null) return;

    setState(() {
      _isTogglingBiometric = true;
      _errorMessage = null;
    });

    try {
      if (enabled) {
        // Enroll biometric - this will prompt the user to verify their fingerprint
        final result = await _biometricAuthService.enrollBiometric(
          username: _currentUser!.username,
        );
        
        if (result.success) {
          setState(() {
            _currentUser = _currentUser!.copyWith(biometricEnabled: true);
            _isTogglingBiometric = false;
          });
          if (mounted) {
            ScaffoldMessenger.of(context).showSnackBar(
              SnackBar(
                content: Text(result.message),
                backgroundColor: Colors.green,
                duration: const Duration(seconds: 3),
              ),
            );
          }
        } else {
          // Cancelled or not possible: fingerprint login stays off
          setState(() {
            _errorMessage = result.message;
            _isTogglingBiometric = false;
          });
        }
      } else {
        // Disable biometric and delete the fingerprint-bound copy of the data key
        final result = await _biometricAuthService.disableBiometric(
          username: _currentUser!.username,
        );
        if (!result.success) {
          setState(() {
            _errorMessage = result.message;
            _isTogglingBiometric = false;
          });
          return;
        }
        setState(() {
          _currentUser = _currentUser!.copyWith(biometricEnabled: false);
          _isTogglingBiometric = false;
        });
        if (mounted) {
          ScaffoldMessenger.of(context).showSnackBar(
            const SnackBar(
              content: Text('Biometric authentication disabled'),
              backgroundColor: Colors.orange,
            ),
          );
        }
      }
    } catch (e) {
      setState(() {
        _errorMessage = 'Failed to update biometric setting: $e';
        _isTogglingBiometric = false;
      });
    }
  }

  /// Small round avatar for a row of the Registered Users list, or the
  /// person icon when the user has none.
  Widget _buildUserAvatar(String? avatarBase64, bool isCurrentUser) {
    if (avatarBase64 != null && avatarBase64.isNotEmpty) {
      try {
        return CircleAvatar(
          radius: 20,
          backgroundImage: MemoryImage(base64Decode(avatarBase64)),
        );
      } on FormatException {
        // Fall through to the icon if the stored avatar is corrupt.
      }
    }
    // Same width as the avatar, so the names line up in every row.
    return SizedBox(
      width: 40,
      child: Icon(
        Icons.person,
        color: isCurrentUser ? Colors.blue : null,
      ),
    );
  }

  Future<void> _loadAvatar() async {
    if (widget.currentUsername.isEmpty) return;
    final avatar = await _avatarService.getAvatar(widget.currentUsername);
    if (mounted) {
      setState(() {
        _avatarBase64 = avatar;
      });
    }
  }

  Future<void> _pickAvatar() async {
    try {
      final ImagePicker picker = ImagePicker();
      final XFile? image = await picker.pickImage(
        source: ImageSource.gallery,
        // Scale down and recompress: the largest avatar is 100 dp wide, so
        // this is enough for any screen density and keeps storage small.
        maxWidth: AvatarService.maxDimension,
        maxHeight: AvatarService.maxDimension,
        imageQuality: AvatarService.jpegQuality,
      );

      if (image != null) {
        await _avatarService.saveAvatar(widget.currentUsername, image.path);
        final avatar = await _avatarService.getAvatar(widget.currentUsername);
        if (!mounted) return;
        setState(() {
          _avatarBase64 = avatar;
        });
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(content: Text('Avatar updated successfully')),
        );
      }
    } catch (e) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Failed to update avatar: $e')),
      );
    }
  }

  Future<void> _deleteAvatar() async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: const Text('Delete Avatar'),
        content: const Text('Remove your avatar picture?'),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(context).pop(false),
            child: const Text('Cancel'),
          ),
          ElevatedButton(
            onPressed: () => Navigator.of(context).pop(true),
            style: ElevatedButton.styleFrom(
              backgroundColor: Colors.red,
              foregroundColor: Colors.white,
            ),
            child: const Text('Delete'),
          ),
        ],
      ),
    );
    if (confirmed != true || !mounted) return;

    try {
      await _avatarService.deleteAvatar(widget.currentUsername);
      if (mounted) {
        setState(() {
          _avatarBase64 = null;
        });
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(content: Text('Avatar deleted successfully')),
        );
      }
    } catch (e) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text('Failed to delete avatar: $e')),
      );
    }
  }

  Future<void> _handleDeleteUser(String username, String password) async {
    setState(() {
      _isDeleting = true;
      _errorMessage = null;
    });

    try {
      // Require password confirmation for deletion
      final result = await _userAuthService.deleteUser(
        username: username,
        password: password,
      );

      if (result.success) {
        // Delete all user-specific data
        await _certificateService.deleteCertificates(username: username);
        await _configManager.deleteConfig(username: username);
        await _avatarService.deleteAvatar(username);
        await DataEncryptionService().deleteKey(username);

        if (mounted) {
          ScaffoldMessenger.of(context).showSnackBar(
            const SnackBar(content: Text('User deleted successfully')),
          );

          // Reload users list
          await _loadUsers();

          // If deleted current user, logout
          if (username == widget.currentUsername) {
            widget.onLogout();
          }
        }
      } else {
        setState(() {
          _errorMessage = result.message;
        });
      }
    } catch (e) {
      setState(() {
        _errorMessage = 'Error deleting user: ${e.toString()}';
      });
    } finally {
      if (mounted) {
        setState(() {
          _isDeleting = false;
        });
      }
    }
  }

  void _showDeleteConfirmDialog(User user) {
    final passwordController = TextEditingController();

    showDialog(
      context: context,
      barrierDismissible: false,
      builder: (context) => AlertDialog(
        title: const Text('Delete User'),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              'Are you sure you want to delete user "${user.username}"?',
            ),
            const SizedBox(height: 16),
            const Text(
              'This action cannot be undone. All data associated with this user will be permanently deleted.',
              style: TextStyle(color: Colors.red),
            ),
            const SizedBox(height: 16),
            if (user.username != widget.currentUsername)
              const Text(
                'Enter password to confirm:',
              ),
            if (user.username == widget.currentUsername)
              const Text(
                'You can only delete your own account. Enter your password to confirm this action.',
              ),
            const SizedBox(height: 8),
            TextField(
              controller: passwordController,
              decoration: InputDecoration(
                labelText: 'Password',
                border: OutlineInputBorder(
                  borderRadius: BorderRadius.circular(8),
                ),
              ),
              obscureText: true,
            ),
          ],
        ),
        actions: [
          TextButton(
            onPressed: _isDeleting ? null : () => Navigator.pop(context),
            child: const Text('Cancel'),
          ),
          ElevatedButton(
            onPressed: _isDeleting
                ? null
                : () {
                    Navigator.pop(context);
                    _handleDeleteUser(user.username, passwordController.text);
                  },
            style: ElevatedButton.styleFrom(
              backgroundColor: Colors.red,
              foregroundColor: Colors.white,
            ),
            child: _isDeleting
                ? const SizedBox(
                    height: 20,
                    width: 20,
                    child: CircularProgressIndicator(
                      strokeWidth: 2,
                      valueColor: AlwaysStoppedAnimation(Colors.white),
                    ),
                  )
                : const Text('Delete'),
          ),
        ],
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('Account Management'),
        elevation: 0,
        leading: IconButton(
          icon: const Icon(Icons.arrow_back),
          onPressed: () {
            Navigator.pop(context);
          },
        ),
      ),
      body: _isLoading
          ? const Center(child: CircularProgressIndicator())
          : SingleChildScrollView(
              child: Padding(
                padding: const EdgeInsets.all(16.0),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    // Error message
                    if (_errorMessage != null)
                      Container(
                        padding: const EdgeInsets.all(12),
                        decoration: BoxDecoration(
                          color: Colors.red[100],
                          borderRadius: BorderRadius.circular(8),
                        ),
                        child: Text(
                          _errorMessage!,
                          style: TextStyle(color: Colors.red[900]),
                        ),
                      ),
                    if (_errorMessage != null) const SizedBox(height: 16),

                    // Current user section
                    Card(
                      child: Padding(
                        padding: const EdgeInsets.all(16),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Text(
                              'Current User',
                              style: Theme.of(context).textTheme.titleMedium,
                            ),
                            const SizedBox(height: 12),
                            Container(
                              padding: const EdgeInsets.all(12),
                              decoration: BoxDecoration(
                                color: Colors.blue[50],
                                borderRadius: BorderRadius.circular(8),
                              ),
                              child: TextField(
                                controller: TextEditingController(
                                  text: widget.currentUsername,
                                ),
                                readOnly: true,
                                decoration: InputDecoration(
                                  icon: const Icon(Icons.person),
                                  border: OutlineInputBorder(
                                    borderRadius: BorderRadius.circular(8),
                                  ),
                                ),
                              ),
                            ),
                            const SizedBox(height: 16),
                            // Avatar Management
                            Container(
                              padding: const EdgeInsets.all(12),
                              decoration: BoxDecoration(
                                color: Colors.blue[50],
                                borderRadius: BorderRadius.circular(8),
                              ),
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: [
                                  Row(
                                    children: [
                                      const Icon(Icons.account_circle),
                                      const SizedBox(width: 12),
                                      const Text(
                                        'Avatar',
                                        style: TextStyle(fontWeight: FontWeight.bold),
                                      ),
                                    ],
                                  ),
                                  const SizedBox(height: 12),
                                  Center(
                                    child: GestureDetector(
                                      onTap: _pickAvatar,
                                      child: CircleAvatar(
                                        radius: 50,
                                        backgroundColor: Colors.grey[300],
                                        backgroundImage: _avatarBase64 != null && _avatarBase64!.isNotEmpty
                                            ? MemoryImage(base64Decode(_avatarBase64!))
                                            : null,
                                        child: _avatarBase64 == null || _avatarBase64!.isEmpty
                                            ? const Icon(Icons.person, size: 40, color: Colors.grey)
                                            : null,
                                      ),
                                    ),
                                  ),
                                  const SizedBox(height: 12),
                                  Row(
                                    mainAxisAlignment: MainAxisAlignment.center,
                                    children: [
                                      ElevatedButton.icon(
                                        onPressed: _pickAvatar,
                                        icon: const Icon(Icons.image),
                                        label: const Text('Change Avatar'),
                                      ),
                                      const SizedBox(width: 8),
                                      if (_avatarBase64 != null && _avatarBase64!.isNotEmpty)
                                        ElevatedButton.icon(
                                          onPressed: _deleteAvatar,
                                          icon: const Icon(Icons.delete),
                                          label: const Text('Delete'),
                                          style: ElevatedButton.styleFrom(
                                            backgroundColor: Colors.red,
                                            foregroundColor: Colors.white,
                                          ),
                                        ),
                                    ],
                                  ),
                                ],
                              ),
                            ),
                            const SizedBox(height: 16),
                            // Biometric toggle
                            Row(
                              mainAxisAlignment: MainAxisAlignment.spaceBetween,
                              children: [
                                Row(
                                  children: [
                                    const Icon(Icons.fingerprint),
                                    const SizedBox(width: 12),
                                    const Text('Biometric Authentication'),
                                  ],
                                ),
                                Switch(
                                  value: _currentUser?.biometricEnabled ?? false,
                                  onChanged: _isTogglingBiometric
                                      ? null
                                      : (value) => _toggleBiometric(value),
                                  activeThumbColor: Colors.green,
                                ),
                              ],
                            ),
                            const SizedBox(height: 12),
                            ElevatedButton(
                              onPressed: () {
                                Navigator.of(context).push(
                                  MaterialPageRoute(
                                    builder: (context) =>
                                        ChangePasswordScreen(
                                          username: widget.currentUsername,
                                          onPasswordChanged: () {
                                            ScaffoldMessenger.of(context)
                                                .showSnackBar(
                                              const SnackBar(
                                                content: Text(
                                                  'Password changed successfully',
                                                ),
                                              ),
                                            );
                                          },
                                        ),
                                  ),
                                );
                              },
                              child: const Row(
                                mainAxisAlignment: MainAxisAlignment.center,
                                children: [
                                  Icon(Icons.vpn_key),
                                  SizedBox(width: 8),
                                  Text('Change Password'),
                                ],
                              ),
                            ),
                          ],
                        ),
                      ),
                    ),
                    const SizedBox(height: 24),

                    // All users section
                    if (_users.isNotEmpty)
                      Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            'Registered Users',
                            style:
                                Theme.of(context).textTheme.titleMedium,
                          ),
                          const SizedBox(height: 12),
                          ListView.builder(
                            shrinkWrap: true,
                            physics: const NeverScrollableScrollPhysics(),
                            itemCount: _users.length,
                            itemBuilder: (context, index) {
                              final user = _users[index];
                              final isCurrentUser =
                                  user.username ==
                                      widget.currentUsername;

                              return Card(
                                margin: const EdgeInsets.only(bottom: 8),
                                color: isCurrentUser
                                    ? Colors.blue[50]
                                    : null,
                                child: ListTile(
                                  leading: _buildUserAvatar(
                                    isCurrentUser
                                        ? _avatarBase64
                                        : _userAvatars[user.username],
                                    isCurrentUser,
                                  ),
                                  title: Text(
                                    user.username,
                                    style: TextStyle(
                                      fontWeight: isCurrentUser
                                          ? FontWeight.bold
                                          : null,
                                    ),
                                  ),
                                  subtitle: Column(
                                    crossAxisAlignment:
                                        CrossAxisAlignment.start,
                                    children: [
                                      if (user.lastLogin != null)
                                        Text(
                                          'Last login: ${user.lastLogin!.toString().split('.')[0]}',
                                        ),
                                      if (user.biometricEnabled)
                                        const Text(
                                          'Biometric: Enabled',
                                          style: TextStyle(
                                            color: Colors.green,
                                          ),
                                        ),
                                    ],
                                  ),
                                  trailing: PopupMenuButton<String>(
                                    onSelected: (value) {
                                      if (value ==
                                          'switch' &&
                                          !isCurrentUser) {
                                        // Leave Account settings: the main
                                        // screen shows the login screen.
                                        Navigator.of(context).popUntil(
                                            (route) => route.isFirst);
                                        widget.onUserSwitched
                                            ?.call(user);
                                      } else if (value ==
                                          'delete') {
                                        _showDeleteConfirmDialog(
                                          user,
                                        );
                                      }
                                    },
                                    itemBuilder:
                                        (BuildContext context) =>
                                            <PopupMenuEntry<String>>[
                                              if (!isCurrentUser)
                                                const PopupMenuItem<String>(
                                                  value: 'switch',
                                                  child: Row(
                                                    children: [
                                                      Icon(
                                                        Icons
                                                            .login,
                                                      ),
                                                      SizedBox(
                                                        width: 8,
                                                      ),
                                                      Text(
                                                        'Switch User',
                                                      ),
                                                    ],
                                                  ),
                                                ),
                                              PopupMenuItem<String>(
                                                value: 'delete',
                                                child: Row(
                                                  children: [
                                                    Icon(
                                                      Icons.delete,
                                                      color: Colors
                                                          .red,
                                                    ),
                                                    const SizedBox(
                                                      width: 8,
                                                    ),
                                                    Text(
                                                      isCurrentUser
                                                          ? 'Delete My Account'
                                                          : 'Delete User',
                                                      style: const TextStyle(
                                                        color:
                                                            Colors
                                                                .red,
                                                      ),
                                                    ),
                                                  ],
                                                ),
                                              ),
                                            ],
                                  ),
                                ),
                              );
                            },
                          ),
                        ],
                      ),
                  ],
                ),
              ),
            ),
    );
  }
}
