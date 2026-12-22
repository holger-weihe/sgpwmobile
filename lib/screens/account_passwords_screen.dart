import 'dart:convert';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:collection/collection.dart';
import '../models/account_tree.dart';
import '../models/cached_account.dart';
import '../models/auth_token.dart';
import '../services/configuration_manager.dart';
import '../services/safeguard_service.dart';
import 'package:sgpwmobile/utils/app_log.dart';
import 'package:sgpwmobile/utils/login_browser.dart';

import '../services/database_service.dart';
import '../services/certificate_service.dart';
import 'setup_screen.dart';
import '../widgets/password_display.dart';
import '../widgets/safeguard_password_dialog.dart';

part 'account_passwords/auth.dart';
part 'account_passwords/offline.dart';
part 'account_passwords/account_data.dart';
part 'account_passwords/password_fetch.dart';
part 'account_passwords/account_cards.dart';

/// Describe a password-cache entry for debug logs without exposing secrets.
String _redactCacheEntry(Map<String, dynamic>? entry) {
  if (entry == null) return 'null';
  return entry
      .map((k, v) => MapEntry(k, k.toLowerCase() == 'password' ? '<redacted>' : v))
      .toString();
}

class AccountPasswordsScreen extends StatefulWidget {
  final ConfigurationManager configManager;
  final SafeguardService safeguardService;
  final Function(VoidCallback)? onScreenReady;
  final String? currentUsername;
  final ValueChanged<int>? onNavigateToScreen;
  final VoidCallback? onLogout;
  final Function(AuthToken?)? onPasswordAuthToken;

  /// Called after the configuration was saved from this screen's setup
  /// overlay. The parent rebuilds its services from the new configuration
  /// (server address, certificate pin) and returns the new SafeguardService.
  final Future<SafeguardService?> Function()? onConfigSaved;

  const AccountPasswordsScreen({
    super.key,
    required this.configManager,
    required this.safeguardService,
    this.onScreenReady,
    this.currentUsername,
    this.onNavigateToScreen,
    this.onLogout,
    this.onPasswordAuthToken,
    this.onConfigSaved,
  });

  @override
  State<AccountPasswordsScreen> createState() => _AccountPasswordsScreenState();
}

class _AccountPasswordsScreenState extends State<AccountPasswordsScreen> {
  late SafeguardService _safeguardService;
  late DatabaseService _databaseService;
  late CertificateService _certificateService;
  
  bool _isLoading = false;
  bool _isOfflineMode = true;
  bool _isFetchingAllPasswords = false; // ← PREVENT concurrent password caching
  String? _errorMessage;
  String? _lastLoadedUsername; // Track which user's data is currently loaded
  AccountsDataResponse? _accountsData; // Current view data: DB in offline mode, API in online mode
  final Map<String, dynamic> _folders = {};
  final Map<String, bool> _expandedNodes = {};
  final Map<String, Map<String, dynamic>> _passwordCache = {};

  final Map<String, bool> _passwordVisibility =
      {}; // Track which passwords are shown
  final Map<String, Map<String, dynamic>> _accountsById =
      {}; // Accounts keyed by ID for fast lookup
  late TextEditingController _searchController;
  String _searchQuery = '';
  // Dual-view state
  bool _isListViewMode = false; // false = Tree View, true = Account List
  bool _accountListExpanded = false; // Account List section collapse state
  bool _treeViewExpanded = true; // Tree View section collapse state
  String _sortOrder = 'asc'; // Sort order for account list ('asc' or 'desc')
  final List<Map<String, dynamic>> _flatAccountList = []; // Cached flat account list

  /// [setState] for the part files (account_passwords/), whose extension
  /// methods may not call the protected [setState] directly.
  void _setState(VoidCallback fn) => setState(fn);

  @override
  void initState() {
    super.initState();
    _safeguardService = widget.safeguardService;
    _databaseService = DatabaseService();
    _certificateService = CertificateService();
    _searchController = TextEditingController();
    _searchController.addListener(_onSearchChanged);
    _initializeOfflineMode();
  }

  @override
  void didUpdateWidget(AccountPasswordsScreen oldWidget) {
    super.didUpdateWidget(oldWidget);
    // The parent recreates SafeguardService whenever the configuration is
    // saved (new server address or certificate pin). Use the new instance;
    // otherwise this screen keeps talking to the old configuration.
    if (!identical(oldWidget.safeguardService, widget.safeguardService)) {
      appLog('[CONFIG] SafeguardService replaced by parent, switching to new instance');
      _safeguardService = widget.safeguardService;
    }

    // If user switched, clear all in-memory cached data to prevent cross-contamination
    if (oldWidget.currentUsername != widget.currentUsername) {
      appLog('[USER_SWITCH] User changed from ${oldWidget.currentUsername} to ${widget.currentUsername}');
      appLog('[USER_SWITCH] Clearing in-memory state...');
      
      // Clear in-memory state (database clearing happens in _initializeOfflineMode)
      _accountsData = null;
      _folders.clear();
      _accountsById.clear();
      _passwordCache.clear();
      _passwordVisibility.clear();
      _expandedNodes.clear();
      _flatAccountList.clear();
      _searchController.clear();
      _searchQuery = '';
      _errorMessage = null;
      _isOfflineMode = true;
      _isListViewMode = false;
      
      // Reload for new user
      _initializeOfflineMode();
    }
  }

  @override
  void dispose() {
    _searchController.removeListener(_onSearchChanged);
    _searchController.dispose();
    super.dispose();
  }

  void _onSearchChanged() {
    setState(() {
      _searchQuery = _searchController.text.toLowerCase();
    });
  }

  void _toggleViewMode() {
    setState(() {
      _isListViewMode = !_isListViewMode;
    });
  }

  void _toggleSortOrder(String newOrder) {
    setState(() {
      _sortOrder = newOrder;
    });
  }

  /// Public method to load account data - called from Connection screen after successful auth
  void loadAccounts() {
    if (mounted) {
      if (_isOfflineMode) {
        _loadAccountDataOffline();
      } else {
        _loadAccountData();
      }
    }
  }

  void _toggleNodeExpanded(String nodeKey) {
    setState(() {
      _expandedNodes[nodeKey] = !(_expandedNodes[nodeKey] ?? false);
    });
  }

  void _togglePasswordVisibility(String accountId) {
    setState(() {
      _passwordVisibility[accountId] =
          !(_passwordVisibility[accountId] ?? false);
    });
  }

  void _copyToClipboard(String value) {
    Clipboard.setData(ClipboardData(text: value));
    ScaffoldMessenger.of(context).showSnackBar(
      const SnackBar(
        content: Text('Copied to clipboard'),
        duration: Duration(seconds: 2),
      ),
    );
  }

  /// Filter tree structure based on search query
  List<Map<String, dynamic>> _filterTreeStructure(List<Map<String, dynamic>> tree) {
    if (_searchQuery.isEmpty) {
      return tree;
    }

    final filtered = <Map<String, dynamic>>[];

    for (final node in tree) {
      final filteredNode = _filterNode(node);
      if (filteredNode != null) {
        filtered.add(filteredNode);
      }
    }

    return filtered;
  }

  /// Recursively filter a node and its children based on search query
  Map<String, dynamic>? _filterNode(Map<String, dynamic> node) {
    // For account nodes, look up the account data to check accountName
    String searchText = '';
    
    if (_isAccount(node)) {
      // For offline accounts, use AccountName/Name from the node (populated during offline tree build)
      if (node.containsKey('_isOfflineAccount') && node['_isOfflineAccount'] == true) {
        // Check all possible field names for account name in offline mode
        final accountName = node['AccountName'] ?? node['accountName'] ?? node['Name'] ?? '';
        searchText = accountName.toString().toLowerCase();
      } else {
        // For online accounts, look up the account data
        final enterpriseAccountId = node['enterpriseAccountId'];
        final account = _getAccountById(enterpriseAccountId);
        if (account != null) {
          final accountName = account['AccountName'] ?? account['Name'] ?? '';
          searchText = accountName.toString().toLowerCase();
        }
      }
    } else {
      // For folders, don't filter - just pass through
      searchText = '';
    }
    
    // Check if current node matches
    final nodeMatches = searchText.isNotEmpty && searchText.contains(_searchQuery);
    
    // Get children - handle as List<dynamic> and convert safely
    final childrenRaw = node['children'];
    final filteredChildren = <Map<String, dynamic>>[];
    bool hasMatchedChildren = false;
    
    if (childrenRaw is List) {
      for (final child in childrenRaw) {
        if (child is Map<String, dynamic>) {
          final filteredChild = _filterNode(child);
          if (filteredChild != null) {
            filteredChildren.add(filteredChild);
            // Check if this child or its descendants are matched
            if (filteredChild['_searchMatched'] == true || 
                _hasMatchedDescendants(filteredChild)) {
              hasMatchedChildren = true;
            }
          }
        }
      }
    }
    
    // Include node if:
    // 1. Node matches search query, OR
    // 2. Any child is included after filtering
    if (nodeMatches || filteredChildren.isNotEmpty) {
      final result = Map<String, dynamic>.from(node);
      if (filteredChildren.isNotEmpty) {
        result['children'] = filteredChildren;
      }
      // Mark this node as matched by search (for auto-expand)
      if (nodeMatches) {
        result['_searchMatched'] = true;
      }
      // Mark folder as matched if it contains matched children
      if (hasMatchedChildren && !nodeMatches) {
        result['_searchMatched'] = true;
      }
      return result;
    }
    
    return null;
  }

  /// Helper to check if a node has matched descendants
  bool _hasMatchedDescendants(Map<String, dynamic> node) {
    if (node['_searchMatched'] == true) {
      return true;
    }
    
    final children = node['children'];
    if (children is List) {
      for (final child in children) {
        if (child is Map<String, dynamic> && _hasMatchedDescendants(child)) {
          return true;
        }
      }
    }
    
    return false;
  }

  /// Sort accounts by name with natural/alphanumeric ordering using collection package
  List<Map<String, dynamic>> _sortAccountsByName(
    List<Map<String, dynamic>> accounts,
    String order,
  ) {
    final sorted = List<Map<String, dynamic>>.from(accounts);
    
    sorted.sort((a, b) {
      final nameA = (a['Name'] ?? a['AccountName'] ?? '').toString();
      final nameB = (b['Name'] ?? b['AccountName'] ?? '').toString();
      final cmp = compareNatural(nameA, nameB);
      return order == 'asc' ? cmp : -cmp;
    });
    
    return sorted;
  }

  /// Build flat account list from tree structure with search and sort applied
  List<Map<String, dynamic>> _getFlatAccountList() {
    // Use cached accounts from _accountsById (populated during data load)
    var flatList = _accountsById.values.toList();

    // Apply search filter
    if (_searchQuery.isNotEmpty) {
      flatList = flatList.where((account) {
        final accountName =
            (account['AccountName'] ?? account['Name'] ?? '')
                .toString()
                .toLowerCase();
        return accountName.contains(_searchQuery);
      }).toList();
    }

    // Apply sorting
    flatList = _sortAccountsByName(flatList, _sortOrder);

    return flatList;
  }

  /// Check if node is a folder (has folderId and folderName, or isFolder=true)
  bool _isFolder(Map<String, dynamic> node) {
    if (node.containsKey('folderId') && node.containsKey('folderName')) {
      return true;
    }
    // For offline nodes, check if explicitly marked as folder
    if (node.containsKey('isFolder')) {
      return node['isFolder'] == true;
    }
    return false;
  }

  /// Check if node is an account (has enterpriseAccountId or accountId with isFolder=false)
  bool _isAccount(Map<String, dynamic> node) {
    // Online mode: has enterpriseAccountId
    if (node.containsKey('enterpriseAccountId')) {
      return true;
    }
    // Offline mode: has accountId and isFolder=false
    if (node.containsKey('accountId') &&
        node.containsKey('isFolder') &&
        node['isFolder'] == false) {
      return true;
    }
    return false;
  }

  /// Build the content widget based on loading/error state
  Widget _buildContent() {
    if (_isLoading) {
      return const Center(child: CircularProgressIndicator());
    }

    if (_errorMessage != null) {
      return Center(
        child: Column(
          mainAxisAlignment: MainAxisAlignment.center,
          children: [
            Icon(Icons.info_outline, size: 64, color: Colors.orange.shade400),
            const SizedBox(height: 16),
            Padding(
              padding: const EdgeInsets.symmetric(horizontal: 32),
              child: Text(
                _errorMessage!,
                textAlign: TextAlign.center,
                style: const TextStyle(fontSize: 16),
              ),
            ),
          ],
        ),
      );
    }

    if (_accountsData == null &&
        !_isOfflineMode &&
        _folders.isEmpty &&
        _accountsData == null) {
      return const Center(child: Text('No accounts found'));
    }

    // Get tree structure based on mode and data availability
    // Prefer offline tree if in offline mode, prefer online tree if in online mode
    List<Map<String, dynamic>> treeStructure = [];

    if (_isOfflineMode) {
      // In offline mode, use offline tree structure
      if (_folders.isNotEmpty) {
        treeStructure = _buildOfflineTreeStructure();
        appLog(
          '[CONTENT] Offline mode: rendered ${treeStructure.length} root nodes from _folders',
        );
      } else {
        appLog('[CONTENT] Offline mode but _folders is empty');
      }
    } else {
      // In online mode, use API tree structure (don't use offline _folders)
      if (_accountsData != null) {
        treeStructure = _buildTreestructure();
        appLog(
          '[CONTENT] Online mode: rendered ${treeStructure.length} root nodes from API tree',
        );
      } else if (_accountsData != null) {
        // Use current data for display
        treeStructure = _buildTreestructure();
        appLog('[CONTENT] Online mode (no online data): using cached data');
      }
    }

    if (treeStructure.isEmpty) {
      return const Center(child: Text('No account data available'));
    }

    // Apply search filter if query is not empty
    if (_searchQuery.isNotEmpty) {
      treeStructure = _filterTreeStructure(treeStructure);
      
      if (treeStructure.isEmpty) {
        return Center(
          child: Column(
            mainAxisAlignment: MainAxisAlignment.center,
            children: [
              Icon(Icons.search_off, size: 64, color: Colors.grey.shade400),
              const SizedBox(height: 16),
              Text(
                'No accounts match "$_searchQuery"',
                style: TextStyle(fontSize: 16, color: Colors.grey.shade600),
              ),
            ],
          ),
        );
      }
    }

    try {
      return SingleChildScrollView(
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            SingleChildScrollView(
              scrollDirection: Axis.horizontal,
              child: Padding(
                padding: const EdgeInsets.all(8.0),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    // Render tree nodes from preferences or offline storage
                    ...treeStructure.asMap().entries.map((entry) {
                      final rootNode = entry.value;
                      try {
                        return _buildTreeNode(
                          rootNode,
                          'root_node_${entry.key}',
                          depth: 0,
                        );
                      } catch (e) {
                        appLog('[ERROR] Failed to render tree node: $e');
                        return Center(child: Text('Error rendering node: $e'));
                      }
                    }),
                  ],
                ),
              ),
            ),
          ],
        ),
      );
    } catch (e) {
      appLog('[ERROR] Failed to build tree content: $e');
      return Center(child: Text('Error loading tree: $e'));
    }
  }

  Widget _buildTreeViewSection() {
    return Card(
      margin: const EdgeInsets.symmetric(horizontal: 8, vertical: 8),
      child: ExpansionTile(
        initiallyExpanded: _treeViewExpanded,
        onExpansionChanged: (expanded) {
          setState(() {
            _treeViewExpanded = expanded;
          });
        },
        title: Row(
          children: [
            const Icon(Icons.folder_open, size: 20),
            const SizedBox(width: 12),
            const Expanded(
              child: Text(
                'Tree View',
                style: TextStyle(fontWeight: FontWeight.w600, fontSize: 16),
              ),
            ),
          ],
        ),
        children: [
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
            child: _buildContent(),
          ),
        ],
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      // AppBar is handled by main.dart in the parent scaffold
      body: Column(
        children: [
          // Offline/Online toggle
          Container(
            padding: const EdgeInsets.all(12),
            color: Colors.grey[100],
            child: Row(
              mainAxisAlignment: MainAxisAlignment.spaceBetween,
              children: [
                Row(
                  children: [
                    Icon(
                      _isOfflineMode ? Icons.cloud_off : Icons.cloud,
                      color: _isOfflineMode ? Colors.orange : Colors.blue,
                    ),
                    const SizedBox(width: 8),
                    Text(
                      _isOfflineMode ? 'Offline Mode' : 'Online Mode',
                      style: const TextStyle(
                        fontSize: 14,
                        fontWeight: FontWeight.w500,
                      ),
                    ),
                  ],
                ),
                Switch(
                  value: !_isOfflineMode,
                  onChanged: _isLoading
                      ? null
                      : (value) {
                          _toggleOfflineMode(!value);
                        },
                ),
              ],
            ),
          ),
          // Search field
          Padding(
            padding: const EdgeInsets.all(8.0),
            child: TextField(
              controller: _searchController,
              decoration: InputDecoration(
                hintText: 'Search accounts...',
                prefixIcon: const Icon(Icons.search),
                suffixIcon: _searchQuery.isNotEmpty
                    ? IconButton(
                        icon: const Icon(Icons.clear),
                        onPressed: () {
                          _searchController.clear();
                          setState(() {
                            _searchQuery = '';
                          });
                        },
                      )
                    : null,
                border: OutlineInputBorder(
                  borderRadius: BorderRadius.circular(8),
                ),
                contentPadding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
              ),
            ),
          ),
          // View Mode toggle
          Container(
            padding: const EdgeInsets.all(12),
            color: Colors.grey[100],
            child: Row(
              mainAxisAlignment: MainAxisAlignment.spaceBetween,
              children: [
                Row(
                  children: [
                    Icon(
                      _isListViewMode ? Icons.list : Icons.account_tree,
                      color: Colors.blue,
                    ),
                    const SizedBox(width: 8),
                    Text(
                      _isListViewMode ? 'List View' : 'Tree View',
                      style: const TextStyle(
                        fontSize: 14,
                        fontWeight: FontWeight.w500,
                      ),
                    ),
                  ],
                ),
                Switch(
                  value: _isListViewMode,
                  onChanged: (value) {
                    _toggleViewMode();
                  },
                ),
              ],
            ),
          ),
          // Content - show list or tree based on mode
          Expanded(
            child: _isListViewMode
                ? SingleChildScrollView(child: _buildAccountListSection())
                : SingleChildScrollView(child: _buildTreeViewSection()),
          ),
        ],
      ),
    );
  }
}
