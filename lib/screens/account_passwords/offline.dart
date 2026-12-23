part of '../account_passwords_screen.dart';

/// Offline mode: loading the cached vault, and switching between offline and online.
extension _VaultOffline on _AccountPasswordsScreenState {
  /// Initialize offline mode from stored user preference
  /// Attempts automatic authentication first if not explicitly set to offline
  Future<void> _initializeOfflineMode() async {
    if (widget.currentUsername == null) return;
    
    // CRITICAL: Clear stale offline data from PREVIOUS user when switching users
    // This prevents loading previous user's cached data (data contamination)
    if (_lastLoadedUsername != null && _lastLoadedUsername != widget.currentUsername) {
      appLog('[INIT] User changed: $_lastLoadedUsername → ${widget.currentUsername}, clearing stale cache for OLD user...');
      try {
        // Clear the OLD user's data, not the new user's data!
        await _databaseService.deleteCachedAccountsForUser(_lastLoadedUsername!);
        await _databaseService.deleteAccountTreeForUser(_lastLoadedUsername!);
        appLog('[INIT] ✅ Stale cache cleared for OLD user: $_lastLoadedUsername');
      } catch (e) {
        appLog('[INIT] ⚠️ Error clearing cache: $e');
      }
    }
    // Update tracking to current user for next switch
    _lastLoadedUsername = widget.currentUsername;
    
    try {
      final user = await _databaseService.getUser(widget.currentUsername!);
      if (user != null && mounted) {
        _setState(() {
          _isOfflineMode = user.isOffline;
        });
        
        // Load data based on initial mode
        if (_isOfflineMode) {
          appLog('[INIT] User preference is offline mode');
          _loadAccountDataOffline();
        } else {
          appLog('[INIT] User preference is online mode, attempting auto-auth...');
          // User prefers online mode, attempt automatic authentication
          _attemptAutoAuthentication();
        }
      } else {
        appLog('[INIT] No user found, attempting auto-auth as first-time login...');
        // First time - attempt auto-auth
        _attemptAutoAuthentication();
      }
    } catch (e) {
      appLog('Error initializing offline mode: $e');
      // On error, fall back to offline
      if (mounted) {
        _loadAccountDataOffline();
      }
    }
  }

  /// Load account data from local database (offline mode)
  Future<void> _loadAccountDataOffline() async {
    if (widget.currentUsername == null) return;

    _setState(() {
      _isLoading = true;
      _errorMessage = null;
    });

    try {
      final treeNodes = await _databaseService.getAccountTreeForUser(
        widget.currentUsername!,
      );
      appLog('[OFFLINE] Loaded ${treeNodes.length} tree nodes from database');

      // Load cached accounts from database
      var cachedAccounts = await _databaseService.getCachedAccountsForUser(
        widget.currentUsername!,
      );
      appLog(
        '[OFFLINE] Loaded ${cachedAccounts.length} cached accounts from database',
      );
      
      // In true offline mode, do NOT attempt API calls
      // API calls should only occur when user explicitly switches to online mode or logs in
      if (cachedAccounts.isEmpty && treeNodes.isEmpty) {
        appLog('[OFFLINE] ⚠️ No offline cache initialized (empty tree nodes and no cached accounts)');
        throw Exception(
          'Offline cache is not yet initialized.\n\nTo use offline mode, first switch to online mode to sync and cache your passwords and account data.',
        );
      }
      
      // Log what we loaded
      appLog('[OFFLINE] === LOADED ACCOUNTS DEBUG ===');
      for (final ca in cachedAccounts.take(3)) {
        appLog('[OFFLINE] Loaded account: id=${ca.id}, name=${ca.name}, url=${ca.url}, notes=${ca.notes}');
        appLog('[OFFLINE] Raw data keys: ${(ca.rawData).keys.toList()}');
        appLog('[OFFLINE] Raw data Url: ${ca.rawData['Url'] ?? ca.rawData['URL']}, Raw data Notes: ${ca.rawData['Notes']}');
      }

      // Populate in-memory accounts map from cached accounts
      _accountsById.clear();
      for (final cachedAccount in cachedAccounts) {
        // Merge rawData with explicit CachedAccount fields to ensure all data is available
        final accountData = Map<String, dynamic>.from(cachedAccount.rawData);
        
        // CRITICAL: Ensure 'Id' field is set for password cache lookup consistency
        if (!accountData.containsKey('Id')) {
          accountData['Id'] = cachedAccount.id;
          appLog('[OFFLINE_LOAD] Set accountData[\'Id\'] = ${cachedAccount.id} (from cachedAccount.id)');
        }
        
        // Ensure URL and Notes fields are present
        if (cachedAccount.url != null && accountData['Url'] == null && accountData['URL'] == null) {
          accountData['Url'] = cachedAccount.url;
        }
        if (cachedAccount.notes != null && accountData['Notes'] == null) {
          accountData['Notes'] = cachedAccount.notes;
        }
        
        // Log date fields for debugging
        appLog('[OFFLINE_LOAD] Account ${cachedAccount.id} dates: CreatedDate=${accountData['CreatedDate']}, ExpirationDate=${accountData['ExpirationDate']}');
        
        _accountsById[cachedAccount.id] = accountData;
        appLog('[OFFLINE_LOAD] Added account ${cachedAccount.id}: name=${cachedAccount.name}, url=${cachedAccount.url}, notes=${cachedAccount.notes}');
      }

      // Pre-load passwords from database for offline mode
      appLog('[OFFLINE] Pre-loading cached passwords from database');
      _passwordCache.clear();
      for (final cachedAccount in cachedAccounts) {
        final accountId = cachedAccount.id.toString(); // Ensure string representation
        
        // Try to retrieve cached password (already decrypted by service)
        final password = await _safeguardService.getCachedPassword(
          accountId: accountId,
          usernameParam: widget.currentUsername,
          isOfflineMode: true,
        );
        
        if (password != null) {
          appLog('[OFFLINE] Loaded cached password for account: $accountId');
          _passwordCache[accountId] = {'Password': password};
        } else {
          appLog('[OFFLINE] No cached password for account: $accountId');
          _passwordCache[accountId] = {'status': 'offline'};
        }
      }
      appLog('[OFFLINE] Pre-loaded ${_passwordCache.length} passwords into cache');
      appLog('[OFFLINE] Password cache keys: ${_passwordCache.keys.toList()}');
      appLog('[OFFLINE] _accountsById keys: ${_accountsById.keys.toList()}');
      for (final entry in _passwordCache.entries.take(5)) {
        appLog('[OFFLINE] Cache[${entry.key}] = ${_redactCacheEntry(entry.value)}');
      }

      _setState(() {
        // Don't clear _accountsData - keep it for offline account display
        _folders.clear();
        _expandedNodes.clear();
        _expandedNodes['root'] = true;

        appLog('[OFFLINE_DB_DUMP] ====== COMPLETE DATABASE STATE ======');
        appLog('[OFFLINE_DB_DUMP] Total nodes loaded: ${treeNodes.length}');
        if (treeNodes.isNotEmpty) {
          appLog('[OFFLINE_DB_DUMP] -- ALL NODES --');
          for (int i = 0; i < treeNodes.length; i++) {
            final node = treeNodes[i];
            final type = node.isFolder ? 'FOLDER' : 'ACCOUNT';
            final parentStr = node.parentId != null ? ', parent=${node.parentId}' : ', parent=null';
            final acctStr = node.accountId != null ? ', account=${node.accountId}' : '';
            appLog('[OFFLINE_DB_DUMP] [$i] $type: id=${node.id}, name="${node.name}"$parentStr$acctStr, depth=${node.depth}, sequenceOrder=${node.sequenceOrder}');
          }
        } else {
          appLog('[OFFLINE_DB_DUMP] ⚠️ NO NODES LOADED FROM DATABASE!');
        }
        appLog('[OFFLINE_DB_DUMP] ====== END DATABASE DUMP ======');

        // Build tree structure from AccountTree nodes
        _buildTreeFromNodes(treeNodes);
        appLog('[OFFLINE] Built ${_folders.length} folders from tree nodes');
        _isLoading = false;
      });
    } catch (e) {
      _setState(() {
        _errorMessage = e.toString().replaceAll('Exception: ', '');
        _isLoading = false;
      });
    }
  }

  /// Build tree structure from database nodes
  void _buildTreeFromNodes(List<AccountTree> nodes, {Map<String, String> freshAccountNames = const {}}) {
    _folders.clear();
    appLog('[TREE_BUILD] === BUILDING TREE WITH ${nodes.length} NODES ===');
    
    // Log all nodes being loaded from database (for debugging folder structure)
    for (final node in nodes) {
      final nodeType = node.isFolder ? 'FOLDER' : 'ACCOUNT';
      final acctId = node.accountId != null ? ', accountId=${node.accountId}' : '';
      appLog('[TREE_BUILD] [DB_NODE] $nodeType: id=${node.id}, name=${node.name}, parentId=${node.parentId}$acctId');
    }
    
    for (final node in nodes) {
      // Use fresh account name if available for this account
      String displayName = node.name;
      if (node.accountId != null) {
        final freshName = freshAccountNames[node.accountId.toString()];
        if (freshName != null) {
          appLog('[TREE_BUILD] Using fresh name for account ${node.accountId}: $displayName -> $freshName');
          displayName = freshName;
        }
      }
      
      // Merge cached account data into tree node data for offline display
      var mergedAccountData = Map<String, dynamic>.from(node.accountData ?? {});
      if (node.accountId != null && _accountsById.containsKey(node.accountId!)) {
        final cachedData = _accountsById[node.accountId]!;
        appLog('[TREE_BUILD] BEFORE MERGE - Node ${node.accountId}: accountData.keys=${mergedAccountData.keys.toList()}, cachedData.keys=${cachedData.keys.toList()}');
        appLog('[TREE_BUILD]   accountData has Url=${mergedAccountData['Url']}, Notes=${mergedAccountData['Notes']}');
        appLog('[TREE_BUILD]   cachedData has Url=${cachedData['Url']}, Notes=${cachedData['Notes']}');
        
        // Merge cached data, but don't override existing node data
        for (final entry in cachedData.entries) {
          if (!mergedAccountData.containsKey(entry.key)) {
            mergedAccountData[entry.key] = entry.value;
          }
        }
        
        appLog('[TREE_BUILD] AFTER MERGE - Node ${node.accountId}: keys=${mergedAccountData.keys.toList()}, Url=${mergedAccountData['Url']}, Notes=${mergedAccountData['Notes']}');
      }
      
      _folders[node.id.toString()] = {
        'name': displayName,
        'isFolder': node.isFolder,
        'parentId': node.parentId,
        'accountId': node.accountId,
        'id': node.id.toString(),
        // Store merged account data with all fields including Notes
        'accountData': mergedAccountData,
      };
      
      if (!node.isFolder && node.accountId != null) {
        appLog('[TREE_BUILD] Stored account node: id=${node.id}, accountId=${node.accountId}, url=${mergedAccountData['Url']}, notes=${mergedAccountData['Notes']}');
      }
    }
    
    // Debug: Print the entire offline data map
    appLog('[OFFLINE_DEBUG] Built _folders map with ${_folders.length} nodes:');
    for (final entry in _folders.entries) {
      final node = entry.value;
      final accountData = node['accountData'] as Map;
      appLog('[OFFLINE_DEBUG]   Node ID=${entry.key}: name=${node['name']}, isFolder=${node['isFolder']}, accountId=${node['accountId']}, Url=${accountData['Url']}, Notes=${accountData['Notes']}');
    }
    
    // CRITICAL: Add any accounts from _accountsById that aren't in the tree (offline display)
    final accountIdsInTree = _folders.values
        .where((n) => n['accountId'] != null)
        .map((n) => n['accountId'].toString())
        .toSet();
    
    int maxNodeId = nodes.isNotEmpty ? nodes.map((n) => n.id).reduce((a, b) => a > b ? a : b) : 0;
    int nextNodeId = maxNodeId + 1;
    
    for (final entry in _accountsById.entries) {
      final accountId = entry.key;
      if (!accountIdsInTree.contains(accountId)) {
        appLog('[TREE_BUILD] Adding account not in tree: id=$accountId, name=${entry.value['Name']}');
        
        // Find root folder to attach this account
        String? rootFolderId;
        for (final folderEntry in _folders.entries) {
          if (folderEntry.value['isFolder'] == true && folderEntry.value['parentId'] == null) {
            rootFolderId = folderEntry.key;
            break;
          }
        }
        
        if (rootFolderId != null) {
          _folders[nextNodeId.toString()] = {
            'name': entry.value['Name'] ?? entry.value['AccountName'] ?? 'Unknown',
            'isFolder': false,
            'parentId': rootFolderId,
            'accountId': accountId,
            'id': nextNodeId.toString(),
            'accountData': entry.value,
          };
          appLog('[TREE_BUILD] ✓ Added missing account to offline tree: $accountId');
          nextNodeId++;
        }
      }
    }
  }

  /// Toggle between offline and online modes
  Future<void> _toggleOfflineMode(bool offline) async {
    if (widget.currentUsername == null) return;

    // If switching to offline, load the synced offline data if available
    if (offline && !_isOfflineMode) {
      // CRITICAL: Save fresh online data BEFORE clearing it
      final freshAccountsData = _accountsData;
      final freshAccountsById = Map<String, Map<String, dynamic>>.from(_accountsById);
      
      try {
        // CRITICAL: Fetch and cache all passwords BEFORE going offline
        // This ensures all passwords are available in offline mode
        appLog('[MODE_SWITCH] 🔒 Fetching all passwords before switching to offline mode...');
        await _fetchAllPasswordsEagerly();
        appLog('[MODE_SWITCH] ✅ Password caching complete');
        
        // NOW set offline mode after password fetch completes
        _setState(() {
          _isOfflineMode = true;
          _isLoading = true;
          _errorMessage = null;
          // Clear all online data when switching to offline
          _accountsData = null; // Clear online tree data
          _accountsById.clear(); // Clear old account cache
          _passwordCache.clear(); // Will be repopulated with offline passwords
        });
        
        // Try to load offline data first
        final treeNodes = await _databaseService.getAccountTreeForUser(
          widget.currentUsername!,
        );

        if (treeNodes.isEmpty) {
          // No offline data - if we have fresh online data, use it; otherwise sync from server
          if (freshAccountsData != null) {
            appLog('[OFFLINE] No cached offline data but have fresh online data - persisting it now');
            await _syncToOfflineMode(freshAccountsData, freshAccountsById);
          } else {
            appLog('[OFFLINE] No offline data and no fresh online data - running full sync workflow');
            await _syncToOfflineMode();
          }
          return;
        }

        // Load cached accounts from database
        final cachedAccounts = await _databaseService.getCachedAccountsForUser(
          widget.currentUsername!,
        );
        appLog(
          '[OFFLINE] Loaded ${cachedAccounts.length} cached accounts from database',
        );
        
        // Log what we loaded from the database BEFORE merging with fresh data
        for (final ca in cachedAccounts) {
          final rawName = ca.rawData['Name'] ?? 'N/A';
          appLog('[OFFLINE] [DB_LOAD] id=${ca.id}, cachedName=${ca.name}, rawDataName=$rawName, url=${ca.url}, notes=${ca.notes}');
        }

        // Build a map of fresh account data from online data if available
        final freshAccountData = <String, Map<String, dynamic>>{};
        if (freshAccountsData != null && freshAccountsData.accounts.isNotEmpty) {
          appLog('[OFFLINE] Building fresh account data map from online data');
          for (final account in freshAccountsData.accounts) {
            if (account is Map<String, dynamic>) {
              final id = account['Id']?.toString();
              if (id != null) {
                freshAccountData[id] = Map<String, dynamic>.from(account);
                appLog('[OFFLINE] Fresh data for ID $id: Name=${account['Name']}, Url=${account['Url']}, Notes=${account['Notes']}');
              }
            }
          }
        }

        // Populate in-memory accounts map from cached accounts, using fresh data when available
        _accountsById.clear();
        for (final cachedAccount in cachedAccounts) {
          final accountData = Map<String, dynamic>.from(cachedAccount.rawData);
          final accountId = cachedAccount.id.toString();
          
          // CRITICAL: Ensure 'Id' field is set for cache lookups
          if (!accountData.containsKey('Id')) {
            accountData['Id'] = accountId;
            appLog('[OFFLINE] Set accountData[\'Id\'] = $accountId (from cachedAccount.id)');
          }
          
          // PRIORITY 1: Get fresh data from online session if available
          if (freshAccountData.containsKey(accountId)) {
            final freshData = freshAccountData[accountId]!;
            // Restore Name, URL and Notes from fresh online data
            if (freshData['Name'] != null) {
              accountData['Name'] = freshData['Name'];
              appLog('[OFFLINE] Restored Name from fresh data: $accountId -> ${freshData['Name']}');
            }
            if (freshData['Url'] != null) {
              accountData['Url'] = freshData['Url'];
              appLog('[OFFLINE] Restored Url from fresh data: $accountId -> ${freshData['Url']}');
            }
            if (freshData['Notes'] != null) {
              accountData['Notes'] = freshData['Notes'];
              appLog('[OFFLINE] Restored Notes from fresh data: $accountId -> ${freshData['Notes']}');
            }
          }
          
          // PRIORITY 2: Ensure fields are present from explicit CachedAccount properties (fallback)
          if (cachedAccount.url != null && (accountData['Url'] == null || accountData['Url'] == '')) {
            accountData['Url'] = cachedAccount.url;
            appLog('[OFFLINE] Added Url from CachedAccount: ${cachedAccount.id} -> ${cachedAccount.url}');
          }
          if (cachedAccount.notes != null && (accountData['Notes'] == null || accountData['Notes'] == '')) {
            accountData['Notes'] = cachedAccount.notes;
            appLog('[OFFLINE] Added Notes from CachedAccount: ${cachedAccount.id} -> ${cachedAccount.notes}');
          }
          
          _accountsById[cachedAccount.id] = accountData;
          appLog(
            '[OFFLINE] Cached account: id=${cachedAccount.id}, name=${accountData['Name'] ?? cachedAccount.name}, url=${accountData['Url']}, notes=${accountData['Notes']}',
          );
        }

        // Pre-load cached passwords from database for offline mode
        appLog('[OFFLINE] Loading cached passwords from database...');
        appLog('[OFFLINE] Using username: ${widget.currentUsername}');
        _passwordCache.clear();
        for (final cachedAccount in cachedAccounts) {
          final accountId = cachedAccount.id.toString(); // ← Ensure string representation
          
          // Try to retrieve cached password (already decrypted by service)
          appLog('[OFFLINE] Attempting to load password for accountId=$accountId (type=${cachedAccount.id.runtimeType}), username=${widget.currentUsername}');
          final password = await _safeguardService.getCachedPassword(
            accountId: accountId,
            usernameParam: widget.currentUsername,
            isOfflineMode: true,
          );
          
          if (password != null && password.isNotEmpty) {
            appLog('[OFFLINE] ✅ SUCCESS: Loaded cached password for account: $accountId (length=${password.length})');
            _passwordCache[accountId] = {'Password': password};
          } else {
            appLog('[OFFLINE] ❌ FAILED: No cached password found for account: $accountId (null=${password == null}, empty=${password?.isEmpty})');
            // Mark as offline - indicates we don't have a cached password
            _passwordCache[accountId] = {'status': 'offline'};
          }
        }
        appLog('[OFFLINE] Pre-loaded offline mode: ${_passwordCache.length} accounts processed, ${_passwordCache.values.where((v) => v.containsKey("Password")).length} with passwords'); 
        appLog('[OFFLINE] Password cache keys: ${_passwordCache.keys.toList()}');
        appLog('[OFFLINE] Password cache status: ${_passwordCache.entries.map((e) => "${e.key}:${e.value.keys.toList()}").toList()}');

        // DIAGNOSTIC: Dump database state before switching to offline
        if (_safeguardService.databaseService != null && widget.currentUsername != null) {
          await _safeguardService.databaseService!.diagnosticDump(widget.currentUsername!);
        }

        // Load and display offline data
        if (mounted) {
          _setState(() {
            // In offline mode, set _accountsData to loaded persisted data
            _accountsData = AccountsDataResponse(
              accounts: cachedAccounts.map((ca) => ca.rawData).toList(),
              endpoint: '', // Not available in offline mode
              folderName: 'Offline', 
              treeData: {},
            );
            _folders.clear();
            _expandedNodes.clear();
            _expandedNodes['root'] = true;
            _buildTreeFromNodes(treeNodes);
            _isLoading = false;
          });
        }

        // Update user's offline preference
        final user = await _databaseService.getUser(widget.currentUsername!);
        if (user != null) {
          final updatedUser = user.copyWith(isOffline: true);
          await _databaseService.updateUser(updatedUser);
        }

        // CRITICAL: Persist the freshly merged account data back to the database
        // This ensures that when the user logs out and logs back in, they get the latest data
        if (widget.currentUsername != null && _accountsById.isNotEmpty) {
          appLog('[OFFLINE] === PERSISTING MERGED FRESH DATA BACK TO DATABASE ===');
          final mergedCachedAccounts = <CachedAccount>[];
          for (final entry in _accountsById.entries) {
            final accountId = entry.key.toString();
            final accountData = entry.value;
            final name = accountData['Name'] ?? 'Unknown';
            final url = accountData['Url']?.toString();
            final notes = accountData['Notes']?.toString();
            final createdDate = accountData['CreatedDate']?.toString();
            final expirationDate = accountData['ExpirationDate']?.toString();
            
            final merged = CachedAccount(
              id: accountId,
              username: widget.currentUsername!,
              name: name.toString(),
              accountName: accountData['AccountName']?.toString(),
              url: url,
              notes: notes,
              hasPassword: accountData['HasPassword'] ?? false,
              endpoint: accountData['endpoint'] ?? '',
              cachedAt: DateTime.now(),
              rawData: accountData,
            );
            mergedCachedAccounts.add(merged);
            final notesPreview = notes != null ? (notes.length > 50 ? '${notes.substring(0, 50)}...' : notes) : "null";
            appLog('[OFFLINE] [PERSIST] Merged account: id=$accountId, name=$name, url=$url, notes=$notesPreview, createdDate=$createdDate, expirationDate=$expirationDate');
          }
          
          // Update database with the merged fresh data
          await _databaseService.deleteCachedAccountsForUser(widget.currentUsername!);
          await _databaseService.insertCachedAccounts(mergedCachedAccounts);
          appLog('[OFFLINE] [PERSIST] ✅ Updated database with ${mergedCachedAccounts.length} merged fresh accounts');
        }

        if (mounted) {
          ScaffoldMessenger.of(context).showSnackBar(
            const SnackBar(content: Text('Switched to offline mode')),
          );
        }
      } catch (e) {
        if (mounted) {
          _setState(() {
            _errorMessage = 'Error switching to offline: $e';
            _isOfflineMode = false; // Revert
            _isLoading = false;
            // Restore online data if available
            if (freshAccountsData != null) {
              _accountsData = freshAccountsData;
              _accountsById.addAll(freshAccountsById);
            }
          });
          ScaffoldMessenger.of(context).showSnackBar(
            SnackBar(content: Text('Failed to switch to offline: $e')),
          );
        }
      }
      return;
    }

    // If switching to online, authenticate first then load from server
    if (!offline && _isOfflineMode) {
      _setState(() {
        _isOfflineMode = false;
        _isLoading = true;
        _errorMessage = null;
        // Clear all offline data to ensure we render fresh online data
        _folders.clear();
        _accountsById.clear(); // ← CRITICAL: Clear old cached account data
      });

      try {
        appLog('[MODE_SWITCH] Attempting to load account data online...');
        
        // Try to load account data first  
        // If we get an error, try to re-authenticate and load again
        AccountsDataResponse? accountsData;
        
        try {
          accountsData = await _safeguardService.getAccountsData();
          appLog('[MODE_SWITCH] ✓ Successfully loaded account data with existing token');
        } catch (loadError) {
          appLog('[MODE_SWITCH] First load attempt failed: $loadError');
          appLog('[MODE_SWITCH] Attempting to re-authenticate with fallback...');
          
          try {
            final token = await _performAuthenticationWithFallback();
            _safeguardService.setPasswordAuthToken(token);
            // Notify parent about token
            if (widget.onPasswordAuthToken != null) {
              widget.onPasswordAuthToken!(token);
            }
            appLog('[MODE_SWITCH] ✓ Re-authenticated successfully');
            
            accountsData = await _safeguardService.getAccountsData();
            appLog('[MODE_SWITCH] ✓ Successfully loaded account data after re-auth');
          } catch (authError) {
            appLog('[MODE_SWITCH] ✗ Re-authentication failed: $authError');
            rethrow;
          }
        }

        if (mounted) {
          // Clear old offline password cache - need fresh passwords in online mode
          _passwordCache.clear();
          
          // Populate account lookup map for fast online access (with cleared _accountsById)
          // This handles both empty and non-empty accounts lists
          if (accountsData.accounts.isNotEmpty) {
            _populateAccountsMap(accountsData.accounts, accountsData.endpoint, treeData: accountsData.treeData);
          }
          
          _setState(() {
            _accountsData = accountsData;
            _isLoading = false;
            _expandedNodes.clear(); // Clear old expansion state
            _expandedNodes['root'] = true;
          });
          
          // Only proceed with password fetching if there are accounts
          if (accountsData.accounts.isNotEmpty) {
            // Eagerly fetch all passwords after setting state
            appLog('[MODE_SWITCH] Waiting for all passwords to be fetched and cached...');
            await _fetchAllPasswordsEagerly();
            appLog('[MODE_SWITCH] All passwords fetched and cached, online mode ready');
          } else {
            appLog('[MODE_SWITCH] ℹ️  No accounts in online vault - online mode ready with empty account list');
            // The vault is empty, so no cached password is still valid
            await _removeStaleCachedPasswords(<String>{});
          }
          
          // CRITICAL: Persist accounts to database for offline access
          appLog('[MODE_SWITCH] Persisting all accounts to database for offline access...');
          if (widget.currentUsername != null) {
            // IMPORTANT: Clear the offline tree and account structure first so
            // it is completely replaced with the online data. Cached passwords
            // are NOT cleared here: _fetchAllPasswordsEagerly() has just
            // refreshed them and already removed entries for deleted accounts.
            appLog('[MODE_SWITCH] 🗑️  Clearing offline tree and accounts for ${widget.currentUsername}...');
            try {
              await _databaseService.deleteAccountTreeForUser(widget.currentUsername!);
              appLog('[MODE_SWITCH] ✓ Deleted tree nodes for user');
              await _databaseService.deleteCachedAccountsForUser(widget.currentUsername!);
              appLog('[MODE_SWITCH] ✓ Deleted cached accounts for user');
            } catch (e) {
              appLog('[MODE_SWITCH] ⚠️  Error clearing offline data: $e');
            }
            
            // Build and persist fresh tree and account structure from online data
            // This replaces the cleared offline data with current online data
            appLog('[MODE_SWITCH] 🔄 Rebuilding offline tree and account structure from online data...');
            try {
              await _convertAndPersistAccountTree(accountsData);
              appLog('[MODE_SWITCH] ✅ Successfully rebuilt and persisted offline tree structure from online data');
            } catch (e) {
              appLog('[MODE_SWITCH] ⚠️  Error persisting tree structure: $e');
            }
          } else {
            appLog('[MODE_SWITCH] ℹ️  No user specified, skipping offline persistence');
          }
        }

        // Update user's offline preference
        final user = await _databaseService.getUser(widget.currentUsername!);
        if (user != null) {
          final updatedUser = user.copyWith(isOffline: false);
          await _databaseService.updateUser(updatedUser);
        }

        if (mounted) {
          ScaffoldMessenger.of(context).showSnackBar(
            const SnackBar(content: Text('Switched to online mode')),
          );
        }
      } catch (e) {
        if (mounted) {
          // Stay offline and show the cached accounts again (the online
          // switch cleared them); report the reason in a short notice.
          _setState(() {
            _isOfflineMode = true;
            _isLoading = false;
          });
          await _loadAccountDataOffline();
          if (!mounted) return;
          ScaffoldMessenger.of(context).showSnackBar(
            SnackBar(
              content: Text(e is LoginCancelledException
                  ? 'Login cancelled. Staying in offline mode.'
                  : 'Could not switch to online: ${loginErrorMessage(e)}'),
            ),
          );
        }
      }
    }
  }

  /// TEST METHOD: Test folder detection and persistence with mock API data
  /// This tests whether the "Home of John Davis" folder would be properly detected and persisted


  /// Comprehensive sync workflow: check prerequisites -> setup if needed -> auth -> load -> persist -> switch to online
  Future<void> _syncToOfflineMode(
    [AccountsDataResponse? freshData, Map<String, Map<String, dynamic>>? freshAccountsById]) async {
    if (!mounted) return;

    _setState(() {
      _isLoading = true;
      _errorMessage = null;
    });

    try {
      // Step 1: Check prerequisites only if we don't have fresh data
      // (If we have fresh data, user was just online and already authenticated)
      bool ready = true;
      if (freshData == null) {
        ready = await _checkPrerequisites();

        if (!ready) {
          // Step 2: Show setup screen overlay
          await _showSetupScreenOverlay();
          // After setup, recheck prerequisites
          ready = await _checkPrerequisites();
          if (!ready) {
            throw Exception(
              'Setup incomplete - configure a client certificate or password login',
            );
          }
        }
        
        // Step 3: Authenticate to Safeguard API
        final authSuccess = await _authenticateToSafeguardAPI();
        if (!authSuccess) {
          throw Exception('Failed to authenticate to Safeguard API');
        }

        // Step 4: Load account data from server
        final loadSuccess = await _loadAndPersistAccountData();
        if (!loadSuccess) {
          throw Exception('Failed to load account data from server');
        }
      } else {
        appLog('[SYNC_OFFLINE] Using fresh online data, skipping authentication');
        // Set the fresh data as our working data
        _accountsData = freshData;
        if (freshAccountsById != null) {
          _accountsById.clear();
          _accountsById.addAll(freshAccountsById);
        }
        
        // CRITICAL: Persist fresh online data to database for offline access
        appLog('[SYNC_OFFLINE] Persisting fresh online data to database...');
        if (_accountsData != null && widget.currentUsername != null) {
          // Persist cached accounts - collect from both flat list AND tree structure
          final allAccountIds = <String>{};
          final cachedAccountsMap = <String, CachedAccount>{};
          
          // Add from flat accounts list
          for (final acc in _accountsData!.accounts) {
            if (acc is Map<String, dynamic>) {
              final ca = CachedAccount.fromApiData(
                acc,
                widget.currentUsername!,
                _accountsData!.endpoint,
              );
              allAccountIds.add(ca.id);
              cachedAccountsMap[ca.id] = ca;
            }
          }
          
          // Add from tree structure (for accounts only in tree, not in flat list)
          if (_accountsData!.treeData?.containsKey('tree') ?? false) {
            _collectAccountsFromTreeForCaching(
              _accountsData!.treeData!['tree'] as List,
              cachedAccountsMap,
              allAccountIds,
              _accountsData!,
            );
          }
          
          final cachedAccounts = cachedAccountsMap.values.toList();
          
          await _databaseService.deleteCachedAccountsForUser(widget.currentUsername!);
          await _databaseService.insertCachedAccounts(cachedAccounts);
          appLog('[SYNC_OFFLINE] ✅ Persisted ${cachedAccounts.length} accounts (${allAccountIds.length} unique IDs)');
          
          // Persist account tree
          await _convertAndPersistAccountTree(_accountsData!);
          appLog('[SYNC_OFFLINE] ✅ Persisted account tree');
        }
      }

      // Step 4b: Cache the accounts data for offline display
      if (_accountsData != null) {
      }

      // Step 5: Update user's offline preference and reload
      final user = await _databaseService.getUser(widget.currentUsername!);
      if (user != null) {
        final updatedUser = user.copyWith(isOffline: true);
        await _databaseService.updateUser(updatedUser);
      }

      // Step 6: Load offline data and update UI
      if (mounted) {
        _setState(() {
          _isOfflineMode = true;
        });
        await _loadAccountDataOffline();
      }

      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(content: Text('Successfully synced offline data')),
        );
      }
    } catch (e) {
      appLog('Error in sync to offline mode: $e');
      if (mounted) {
        _setState(() {
          _errorMessage = 'Sync failed: $e';
          // Revert mode
          _isOfflineMode = false;
          _isLoading = false;
        });
        ScaffoldMessenger.of(
          context,
        ).showSnackBar(SnackBar(content: Text('Sync failed: $e')));
      }
    }
  }

}
