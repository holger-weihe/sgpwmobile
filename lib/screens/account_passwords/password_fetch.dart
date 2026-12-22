part of '../account_passwords_screen.dart';

/// Fetching account passwords from Safeguard and caching them for offline use.
extension _VaultPasswords on _AccountPasswordsScreenState {
  /// Fetch all passwords eagerly when in online mode - SEQUENTIAL to avoid database lock
  Future<void> _fetchAllPasswordsEagerly() async {
    if (_accountsData == null || _isOfflineMode) return;
    
    _isFetchingAllPasswords = true; // ← LOCK: Prevent concurrent caching
    appLog('[FETCH_ALL] 🔒 LOCK ACQUIRED: Preventing concurrent password fetches');
    
    try {
      appLog('[FETCH_ALL] === START ===');
      // The existing offline cache is NOT cleared up front: a failed or partial
      // fetch must not leave the user without offline passwords. Each fetched
      // password replaces its cached copy; stale entries are removed at the end.

      // Collect ALL accounts from both flat list AND tree structure
      final collectedAccounts = <String, Map<String, dynamic>>{};
      
      // Add from flat accounts list
      for (final account in _accountsData!.accounts) {
        if (account is Map<String, dynamic>) {
          final id = account['Id']?.toString();
          if (id != null) collectedAccounts[id] = account;
        }
      }
      
      // Add from tree (for nested accounts)
      if (_accountsData!.treeData?['tree'] is List) {
        _collectAccountsFromTree(_accountsData!.treeData!['tree'] as List, collectedAccounts);
      }
      
      appLog('[FETCH_ALL] Collected ${collectedAccounts.length} total unique accounts');
      
      final accountsToCache = <String>[];
      final passwordsToCache = <String, String>{};
      final accountNames = <String, String>{};
      
      // PHASE 1: Fetch all passwords first WITHOUT database caching
      appLog('[FETCH_ALL] === PHASE 1: Fetching all passwords from API ===');
      int totalToFetch = 0;
      for (final MapEntry(key: id, value: account) in collectedAccounts.entries) {
        if (!(account['HasPassword'] ?? false)) {
          appLog('[FETCH_ALL] Skipping $id: no password flag');
          continue;
        }
        totalToFetch++;
        
        appLog('[FETCH_ALL] 🌐 Fetching password for account $id from API...');
        _passwordCache[id] = {'status': 'loading'};
        try {
          final pwd = await _safeguardService.getAccountPassword(_accountsData!.endpoint, id);
          if (pwd != null) {
            final val = pwd is String ? pwd : (pwd['Password'] ?? '');
            if (val.isNotEmpty) {
              accountsToCache.add(id);
              passwordsToCache[id] = val;
              accountNames[id] = account['Name']?.toString() ?? 'Unknown';
              appLog('[FETCH_ALL] ✅ Fetched password for $id (length=${val.length})');
            } else {
              appLog('[FETCH_ALL] ⚠️ Empty password for $id');
            }
          } else {
            appLog('[FETCH_ALL] ❌ No password data for $id');
          }
        } catch (e) {
          appLog('[FETCH_ALL] 💥 Error fetching $id: $e');
          if (mounted) _setState(() { _passwordCache[id] = {'error': e.toString()}; });
        }
      }
      
      appLog('[FETCH_ALL] === PHASE 1 COMPLETE: Fetched ${accountsToCache.length}/$totalToFetch passwords ===');
      
      // Accounts that currently have a password in the vault; cached passwords
      // for any other account (removed, access revoked, no password) are stale.
      final currentPasswordAccountIds = collectedAccounts.entries
          .where((e) => (e.value['HasPassword'] ?? false) == true)
          .map((e) => e.key)
          .toSet();

      if (accountsToCache.isEmpty) {
        if (totalToFetch > 0) {
          // Every fetch failed - most likely a connection or login problem.
          // Keep the existing offline cache untouched.
          appLog('[FETCH_ALL] ⚠️ All $totalToFetch password fetches failed, keeping existing offline cache');
        } else {
          // The vault has no accounts with passwords: nothing should stay cached
          await _removeStaleCachedPasswords(currentPasswordAccountIds);
        }
        return;
      }

      // PHASE 2: Cache passwords (each insert replaces the account's previous copy)
      appLog('[FETCH_ALL] === PHASE 2: Caching passwords to database ===');
      int s = 0, f = 0;
      for (final id in accountsToCache) {
        try {
          appLog('[FETCH_ALL] 💾 [$s+1/${accountsToCache.length}] Caching $id...');
          final cacheStartTime = DateTime.now();
          
          // Get the account details for expiration dates
          final account = collectedAccounts[id];
          final expirationDateStr = account?['ExpirationDate'] as String?;
          final createdDateStr = account?['CreatedDate'] as String?;
          final accountExpirationDate = expirationDateStr != null ? DateTime.tryParse(expirationDateStr) : null;
          final accountCreatedDate = createdDateStr != null ? DateTime.tryParse(createdDateStr) : null;
          
          await _safeguardService.cachePassword(
            accountId: id, 
            passwordValue: passwordsToCache[id]!,
            accountName: accountNames[id]!,
            usernameParam: widget.currentUsername,
            accountExpirationDate: accountExpirationDate,
            accountCreatedDate: accountCreatedDate,
          );
          // No delay needed: sqflite has committed the write when the call returns
          appLog('[FETCH_ALL] ✓ Cached $id (${DateTime.now().difference(cacheStartTime).inMilliseconds}ms)');

          // Update memory cache with actual password
          appLog('[FETCH_ALL] 🔄 [BEFORE setState] _passwordCache[$id] = ${_redactCacheEntry(_passwordCache[id])}');
          appLog('[FETCH_ALL] 🔄 [UPDATING] Setting password for $id to length=${passwordsToCache[id]!.length}');
          
          if (mounted) {
            _setState(() { 
              _passwordCache[id] = {'Password': passwordsToCache[id]!};
              appLog('[FETCH_ALL] 🔄 [AFTER setState] _passwordCache[$id] = ${_redactCacheEntry(_passwordCache[id])}');
            });
          } else {
            appLog('[FETCH_ALL] ⚠️ [NOT MOUNTED] Cannot update cache for $id');
          }
          
          // Verify the memory cache was actually updated
          appLog('[FETCH_ALL] 🔍 [VERIFY] _passwordCache[$id].keys = ${_passwordCache[id]?.keys.toList()}');
          
          s++;
          appLog('[FETCH_ALL] ✅ [$s] $id SUCCESS');
        } catch (e) {
          appLog('[FETCH_ALL] ❌ Caching failed for $id: $e');
          f++;
        }
      }
      
      appLog('[FETCH_ALL] === END: $s stored, $f failed ===');

      // Remove cached passwords for accounts no longer in the vault. Accounts
      // whose fetch failed this time keep their previous cached copy.
      await _removeStaleCachedPasswords(currentPasswordAccountIds);

      // DIAGNOSTIC: Dump database state after caching complete
      if (_safeguardService.databaseService != null && widget.currentUsername != null) {
        await _safeguardService.databaseService!.diagnosticDump(widget.currentUsername!);
      }
    } finally {
      _isFetchingAllPasswords = false; // ← LOCK RELEASED
      appLog('[FETCH_ALL] 🔓 LOCK RELEASED: Concurrent caching now allowed');
    }
  }

  /// Delete cached passwords for accounts that are not in [currentAccountIds]
  /// (removed from the vault, access revoked, or no longer having a password).
  Future<void> _removeStaleCachedPasswords(Set<String> currentAccountIds) async {
    final db = _safeguardService.databaseService;
    final username = widget.currentUsername;
    if (db == null || username == null) return;

    try {
      final cached = await db.getCachedPasswordsForUser(username);
      var removed = 0;
      for (final entry in cached) {
        if (!currentAccountIds.contains(entry.accountId)) {
          await db.deleteCachedPassword(username, entry.accountId);
          removed++;
        }
      }
      if (removed > 0) {
        appLog('[FETCH_ALL] 🧹 Removed $removed stale cached password(s)');
      }
    } catch (e) {
      appLog('[FETCH_ALL] ⚠️ Could not remove stale cached passwords: $e');
    }
  }
  
  /// Recursively collect accounts from tree nodes
  void _collectAccountsFromTree(List<dynamic> nodes, Map<String, Map<String, dynamic>> result) {
    for (final node in nodes) {
      if (node is! Map<String, dynamic>) continue;
      
      // If node has account detail, extract it
      final accountData = node['accountData'];
      if (accountData is Map<String, dynamic>) {
        final id = accountData['Id']?.toString();
        if (id != null) result[id] = accountData;
      }
      
      // Recurse into children
      if (node['children'] is List) {
        _collectAccountsFromTree(node['children'] as List<dynamic>, result);
      }
    }
  }

  /// Collect all accounts from tree structure and convert to CachedAccount objects
  /// This ensures accounts only in the tree (not in flat list) are also cached for offline
  void _collectAccountsFromTreeForCaching(
    List<dynamic> nodes,
    Map<String, CachedAccount> cachedAccountsMap,
    Set<String> processedIds,
    AccountsDataResponse accountsData,
  ) {
    for (final node in nodes) {
      if (node is! Map<String, dynamic>) continue;
      
      // Check if this node represents an account
      final hasAccountId = node.containsKey('Id') || node.containsKey('id') || node.containsKey('AccountId');
      if (hasAccountId) {
        final accountId = (node['Id'] ?? node['id'] ?? node['AccountId'])?.toString();
        if (accountId != null && !processedIds.contains(accountId)) {
          // This account is in tree but not in flat list - create CachedAccount from tree node
          appLog('[TREE_CACHE] Found tree-only account: id=$accountId, name=${node['Name']}');
          try {
            final ca = CachedAccount.fromApiData(
              node,
              widget.currentUsername!,
              accountsData.endpoint,
            );
            cachedAccountsMap[ca.id] = ca;
            processedIds.add(accountId);
            appLog('[TREE_CACHE] ✓ Created CachedAccount for tree-only account: ${ca.name}');
          } catch (e) {
            appLog('[TREE_CACHE] ✗ Failed to create CachedAccount from tree node: $e');
          }
        }
      }
      
      // Recurse into children
      if (node['children'] is List) {
        _collectAccountsFromTreeForCaching(
          node['children'] as List<dynamic>,
          cachedAccountsMap,
          processedIds,
          accountsData,
        );
      }
    }
  }

  Future<void> _fetchPasswordIfNeeded(Map<String, dynamic> account) async {
    appLog('[FETCH_PWD] === START _fetchPasswordIfNeeded ===');
    
    // Use 'Id' (uppercase) as that's what the API returns
    final accountId = account['Id']?.toString();
    appLog('[FETCH_PWD] Extracted accountId: $accountId, account.keys=${account.keys.toList()}');
    
    if (accountId == null) {
      appLog('[FETCH_PWD] ERROR: Cannot fetch password - no Id found in account: ${account.keys}');
      return;
    }

    appLog('[FETCH_PWD] Checking password for account ID: $accountId');

    // Check if already cached or fetching
    if (_passwordCache.containsKey(accountId)) {
      appLog('[FETCH_PWD] Already in cache, skipping: $accountId');
      return;
    }
    
    // In offline mode, passwords should already be pre-loaded or unavailable
    // Don't attempt to fetch - cache is pre-populated during offline mode switch
    if (_isOfflineMode) {
      appLog('[FETCH_PWD] In offline mode, passwords already pre-loaded from database');
      appLog('[FETCH_PWD] Skipping fetch: _isOfflineMode=true');
      return;
    }
    
    appLog('[FETCH_PWD] mounted=$mounted');
    if (!mounted) {
      appLog('[FETCH_PWD] Not mounted, skipping');
      return;
    }

    // Mark as fetching to prevent duplicate requests
    appLog('[FETCH_PWD] Setting loading status for $accountId');
    _passwordCache[accountId] = {'status': 'loading'};
    appLog('[FETCH_PWD] Cache state after setting loading: ${_redactCacheEntry(_passwordCache[accountId])}');

    try {
      final hasPassword = account['HasPassword'] ?? false;
      appLog('[FETCH_PWD] Account $accountId HasPassword: $hasPassword');
      appLog('[FETCH_PWD] _accountsData=${_accountsData != null ? "SET" : "NULL"}');

      // Fetch passwords only in ONLINE mode
      if (hasPassword && _accountsData != null) {
        appLog('[FETCH_PWD] Starting async password fetch for account: $accountId from online endpoint');
        final password = await _safeguardService.getAccountPassword(
          _accountsData!.endpoint,
          accountId,
        );
        
        appLog('[FETCH_PWD] Password fetch completed, password=${password != null ? "RECEIVED" : "NULL"}');
        appLog('[FETCH_PWD] mounted=$mounted before setState');

        if (mounted) {
          if (password != null) {
            appLog('[FETCH_PWD] Password fetched successfully for: $accountId, type=${password.runtimeType}');
            appLog('[FETCH_PWD] Calling setState with password');
            
            // Extract password value
            final passwordValue = password is String ? password : (password['Password'] ?? '');
            appLog('[FETCH_PWD] Extracted passwordValue for $accountId: length=${passwordValue.length}, isString=${password is String}');
            
            // Only cache if we have a non-empty password
            if (passwordValue.isNotEmpty) {
              // 🔒 CRITICAL: Skip caching if bulk fetch is in progress to avoid database lock
              if (_isFetchingAllPasswords) {
                appLog('[FETCH_PWD] ⏭️  SKIP cache for $accountId: Bulk password fetch in progress (lock held)');
                if (mounted) _setState(() { _passwordCache[accountId] = password; });
              } else {
                appLog('[FETCH_PWD] ⏳ Caching password to database for $accountId...');
                try {
                  // Get account expiration dates
                  final expirationDateStr = account['ExpirationDate'] as String?;
                  final createdDateStr = account['CreatedDate'] as String?;
                  final accountExpirationDate = expirationDateStr != null ? DateTime.tryParse(expirationDateStr) : null;
                  final accountCreatedDate = createdDateStr != null ? DateTime.tryParse(createdDateStr) : null;
                  
                  // AWAIT the database write to complete before proceeding
                  await _safeguardService.cachePassword(
                    accountId: accountId,
                    passwordValue: passwordValue,
                    accountName: account['Name']?.toString() ?? 'Unknown',
                    usernameParam: widget.currentUsername,
                    accountExpirationDate: accountExpirationDate,
                    accountCreatedDate: accountCreatedDate,
                  );
                  appLog('[FETCH_PWD] ✅ Database write complete for $accountId');
                } catch (e) {
                  appLog('[FETCH_PWD] ❌ ERROR caching password for $accountId: $e');
                }
              }
            } else {
              appLog('[FETCH_PWD] ⚠️  Skipping cache: password value is empty for $accountId');
            }
            
            if (mounted) {
              _setState(() {
                _passwordCache[accountId] = password;
                appLog('[FETCH_PWD] After setState, cache[accountId]=${_redactCacheEntry(_passwordCache[accountId])}');
              });
            }
          } else {
            appLog('[FETCH_PWD] ERROR: Password response was null for: $accountId');
            _setState(() {
              _passwordCache[accountId] = {'error': 'Password was null'};
            });
          }
        } else {
          appLog('[FETCH_PWD] ERROR: Not mounted when trying to setState');
        }
      } else {
        appLog('[FETCH_PWD] Skipping fetch: hasPassword=$hasPassword, _accountsData=${_accountsData != null}');
        // Mark as unavailable
        _passwordCache[accountId] = {'unavailable': true};
      }
    } catch (e) {
      appLog('[FETCH_PWD] Exception during fetch: $e');
      if (mounted) {
        _setState(() {
          _passwordCache[accountId] = {'error': e.toString()};
        });
      }
    }
    
    appLog('[FETCH_PWD] === END _fetchPasswordIfNeeded ===');
  }

  /// Get account by enterprise account ID (works with both int and string IDs)
  /// Searches: in-memory map, API response, and cached data
  Map<String, dynamic>? _getAccountById(dynamic accountId) {
    if (accountId == null) return null;
    
    final idStr = accountId.toString();
    
    // First check in-memory map (populated from both online and offline data)
    if (_accountsById.containsKey(idStr)) {
      return _accountsById[idStr];
    }

    // Fallback: search in API response if available
    final accountsSource = _accountsData;
    if (accountsSource == null) return null;
    
    try {
      final accountsList = accountsSource.accounts;
      for (final acc in accountsList) {
        if (acc is Map<String, dynamic>) {
          // Try matching by Id field
          if (acc['Id']?.toString() == idStr) {
            return acc;
          }
        }
      }
        } catch (e) {
      appLog('[DEBUG] Error searching accounts: $e');
    }
    
    return null;
  }

  /// Build tree structure from preferences (online mode)
  /// Returns a list of root tree nodes
  List<Map<String, dynamic>> _buildTreestructure() {
    // Use current view data: online in online mode, DB data in offline mode
    final accountsSource = _accountsData;
    
    if (accountsSource == null) {
      appLog('[TREE] No accounts source available (both online and cached are null)');
      return [];
    }

    // If treeData exists, use it
    if (accountsSource.treeData != null) {
      try {
        final tree = accountsSource.treeData?['tree'];
        if (tree is List && tree.isNotEmpty) {
          appLog('[TREE] Found tree with ${tree.length} root node(s)');
          for (var i = 0; i < tree.length; i++) {
            final node = tree[i];
            if (node is Map<String, dynamic>) {
              appLog(
                '[TREE] Root node $i: folderName=${node['folderName']}, children=${(node['children'] as List?)?.length ?? 0}',
              );
            }
          }
          // Convert each node in the list, ensuring proper type structure
          return tree.map((node) {
            if (node is Map<String, dynamic>) {
              return _normalizeTreeNode(node);
            }
            return <String, dynamic>{};
          }).toList();
        } else {
          appLog('[TREE] Tree is not a list or is empty: ${tree.runtimeType}');
        }
      } catch (e) {
        appLog('[TREE] Error building tree structure: $e');
      }
    } else {
      appLog('[TREE] No tree preference available - building fallback tree from accounts list');
    }

    // Fallback: If no tree data or tree is empty, build a simple tree from flat accounts list
    if (accountsSource.accounts.isNotEmpty) {
      appLog('[TREE] Building fallback tree with ${accountsSource.accounts.length} accounts under root folder');
      final rootFolder = {
        'folderName': accountsSource.folderName,
        'folderId': 'root',
        'children': accountsSource.accounts.map((account) {
          if (account is Map<String, dynamic>) {
            return {
              'Id': account['Id'] ?? account['id'] ?? 'unknown',
              'Name': account['Name'] ?? account['name'] ?? 'Unnamed Account',
              'children': [],
              ...account, // Include all original fields
            };
          }
          return <String, dynamic>{};
        }).toList(),
      };
      return [rootFolder];
    }

    appLog('[TREE] No tree data and no accounts available');
    return [];
  }

  /// Recursively normalize a tree node to ensure proper types
  Map<String, dynamic> _normalizeTreeNode(dynamic node) {
    if (node is! Map<String, dynamic>) {
      return <String, dynamic>{};
    }

    final normalized = Map<String, dynamic>.from(node);

    // Normalize children if present
    final children = node['children'];
    if (children is List) {
      normalized['children'] = children.map((child) {
        if (child is Map<String, dynamic>) {
          return _normalizeTreeNode(child);
        }
        return <String, dynamic>{};
      }).toList();
    }

    return normalized;
  }

  /// Build tree structure from offline folders map
  /// Returns a list of root tree nodes from persisted data
  List<Map<String, dynamic>> _buildOfflineTreeStructure() {
    if (_folders.isEmpty) {
      appLog('[OFFLINE TREE] No folders data available');
      return [];
    }

    try {
      final rootNodes = <Map<String, dynamic>>[];

      // Find all root nodes (parentId == null)
      for (final nodeEntry in _folders.entries) {
        final node = nodeEntry.value as Map<String, dynamic>;
        if (node['parentId'] == null) {
          final treeNode = _buildOfflineTreeNode(node);
          rootNodes.add(treeNode);
        }
      }

      appLog('[OFFLINE TREE] Found ${rootNodes.length} root node(s)');
      return rootNodes;
    } catch (e) {
      appLog('[OFFLINE TREE] Error building offline tree: $e');
    }
    return [];
  }

  /// Build a tree node recursively from offline folders data
  Map<String, dynamic> _buildOfflineTreeNode(Map<String, dynamic> node) {
    final nodeId = node['id']?.toString() ?? 'unknown';
    final children = <Map<String, dynamic>>[];

    // Extract folder name with VERY comprehensive fallback
    final rawName = node['name'];
    String folderName = '';
    if (rawName != null) {
      folderName = rawName.toString().trim();
    }
    if (folderName.isEmpty) {
      // Fallback to other possible name fields from API or database
      for (final key in [
        'folderName',
        'Folder',
        'accountName',
        'AccountName',
        'title',
        'Title',
        'Name',
      ]) {
        if (node[key] != null) {
          final val = node[key].toString().trim();
          if (val.isNotEmpty && val != 'Unknown') {
            folderName = val;
            break;
          }
        }
      }
    }
    if (folderName.isEmpty) {
      folderName = node['isFolder'] == true ? 'Unnamed Folder' : 'Unnamed Item';
    }

    appLog(
      '[DEBUG] _buildOfflineTreeNode: id=$nodeId, rawName=$rawName, folderName="$folderName", isFolder=${node['isFolder']}, nodeKeys=${node.keys.toList()}',
    );
    
    // Debug: Print the actual node data for account nodes
    if (node['isFolder'] != true) {
      appLog('[OFFLINE_DEBUG] Account node data: $node');
      if (node['accountData'] != null) {
        appLog('[OFFLINE_DEBUG] AccountData content: ${node['accountData']}');
      }
    }

    // Find all children of this node
    for (final childEntry in _folders.entries) {
      final child = childEntry.value as Map<String, dynamic>;
      if (child['parentId']?.toString() == nodeId) {
        children.add(_buildOfflineTreeNode(child));
      }
    }

    // For account nodes (isFolder=false), include account data
    final result = {
      'folderName': folderName,
      'folderId': node['id'],
      'isFolder': node['isFolder'],
      'accountId': node['accountId'],
      'children': children,
    };

    // If this is an account node (not a folder), merge in account data and mark as offline
    if (node['isFolder'] != true) {
      // Mark as offline account node
      result['_isOfflineAccount'] = true;
      
      // Try to get account data from multiple sources
      Map<String, dynamic>? accountData;
      String? accountId = node['accountId'];  // May be null from database
      
      appLog('[OFFLINE_DEBUG] Processing account node: accountId from DB=$accountId, nodeId=$nodeId');
      
      // FIRST: Extract the actual account ID from node's accountData if not already set - try multiple key variations
      if (accountId == null && node['accountData'] != null && (node['accountData'] as Map).isNotEmpty) {
        final nodeAccountData = node['accountData'] as Map<String, dynamic>;
        accountId = nodeAccountData['Id']?.toString() ?? 
                    nodeAccountData['id']?.toString() ??
                    nodeAccountData['EnterpriseAccountId']?.toString() ??
                    nodeAccountData['enterpriseAccountId']?.toString();
        appLog('[OFFLINE] Extracted accountId from node accountData: $accountId (tried Id, id, EnterpriseAccountId, enterpriseAccountId)');
      }
      
      // PRIORITY 1: Try _accountsById map FIRST (populated from cached accounts with real names)
      if (accountId != null) {
        final idStr = accountId.toString();
        appLog('[OFFLINE] Looking up in _accountsById for key: "$idStr"');
        appLog('[OFFLINE] _accountsById keys available: ${_accountsById.keys.toList()}');
        if (_accountsById.containsKey(idStr)) {
          accountData = _accountsById[idStr];
          appLog('[OFFLINE] ✓ FOUND in _accountsById for id=$idStr: name=${accountData?['Name']}, url=${accountData?['Url']}, notes=${accountData?['Notes']}');
        } else {
          appLog('[OFFLINE] ✗ NOT FOUND in _accountsById: id=$idStr');
        }
      } else {
        appLog('[OFFLINE] accountId is null, cannot lookup in _accountsById');
      }
      
      // PRIORITY 2: Fall back to accountData in the node itself (may have generic names)
      if (accountData == null && node['accountData'] != null && (node['accountData'] as Map).isNotEmpty) {
        accountData = node['accountData'] as Map<String, dynamic>;
        appLog('[OFFLINE] Fallback: Using accountData from node (from merged _accountsById data): url=${accountData['Url']}, notes=${accountData['Notes']}');
      }
      
      // Third try current accounts data (online or cached)
      if (accountData == null && accountId != null) {
        final accountsSource = _accountsData;
        if (accountsSource != null) {
          try {
            accountData = accountsSource.accounts
                .cast<Map<String, dynamic>>()
                .firstWhere(
                  (acc) => acc['Id']?.toString() == accountId?.toString(),
                  orElse: () => {},
                );
            if (accountData.isNotEmpty ?? false) {
              appLog('[OFFLINE] Found accountData in accountsSource for accountId=$accountId');
            }
          } catch (e) {
            accountData = null;
          }
        } else {
          appLog('[OFFLINE] No accountsSource available (_accountsData is null)');
        }
      }
      
      // Populate result with account data if found
      if (accountData != null && accountData.isNotEmpty) {
        result['Name'] = accountData['Name'] ?? node['name'] ?? 'Unknown';
        result['AccountName'] =
            accountData['AccountName'] ??
            accountData['name'] ??
            'Unknown Account';
        result['Url'] = accountData['Url'] ?? accountData['URL'] ?? '';
        result['Notes'] = accountData['Notes'] ?? '';
        result['HasPassword'] = accountData['HasPassword'] ?? false;
        result['Id'] = accountId;
        // Include date fields for proper expiration display
        result['CreatedDate'] = accountData['CreatedDate'];
        result['ExpirationDate'] = accountData['ExpirationDate'];
        appLog('[OFFLINE] ✓ Populated account result for $accountId:');
        appLog('[OFFLINE]   Name=${result['Name']}, AccountName=${result['AccountName']}');
        appLog('[OFFLINE]   Url=${result['Url']}, Notes=${result['Notes']}');
        appLog('[OFFLINE]   HasPassword=${result['HasPassword']}');
        appLog('[OFFLINE]   CreatedDate=${result['CreatedDate']}, ExpirationDate=${result['ExpirationDate']}');
      } else {
        // No account data available, use basic info
        result['Name'] = node['name'] ?? 'Unknown';
        result['AccountName'] = 'Unknown Account';
        result['Url'] = '';
        result['Notes'] = '';
        result['HasPassword'] = false;
        result['Id'] = accountId;
        result['CreatedDate'] = null;
        result['ExpirationDate'] = null;
        appLog('[OFFLINE] ✗ No account data found for accountId=$accountId, used fallback (result will be empty: Url and Notes)');
      }
    }

    return result;
  }

  /// Get children of a tree node
  List<Map<String, dynamic>> _getNodeChildren(Map<String, dynamic> node) {
    final children = node['children'];
    if (children is List) {
      return children.cast<Map<String, dynamic>>();
    }
    return [];
  }

}
