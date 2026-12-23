part of '../account_passwords_screen.dart';

/// Loading account data from Safeguard and saving it for offline use.
extension _VaultData on _AccountPasswordsScreenState {
  /// Load and persist account data from Safeguard API
  Future<bool> _loadAndPersistAccountData() async {
    try {
      final accountsData = await _safeguardService.getAccountsData();

      // Populate in-memory accounts map (handles empty lists)
      if (accountsData.accounts.isNotEmpty) {
        _populateAccountsMap(accountsData.accounts, accountsData.endpoint, treeData: accountsData.treeData);
      }

      // Save accounts to database for offline access
      if (widget.currentUsername != null) {
        // Collect ALL accounts from both flat list AND tree structure
        final allAccountIds = <String>{};
        final cachedAccountsMap = <String, CachedAccount>{};
        
        // Add from flat accounts list
        for (final acc in accountsData.accounts) {
          if (acc is Map<String, dynamic>) {
            final ca = CachedAccount.fromApiData(
              acc,
              widget.currentUsername!,
              accountsData.endpoint,
            );
            allAccountIds.add(ca.id);
            cachedAccountsMap[ca.id] = ca;
          }
        }
        
        // Add from tree structure (for accounts only in tree, not in flat list)
        if (accountsData.treeData?.containsKey('tree') ?? false) {
          _collectAccountsFromTreeForCaching(
            accountsData.treeData!['tree'] as List,
            cachedAccountsMap,
            allAccountIds,
            accountsData,
          );
        }
        
        final cachedAccounts = cachedAccountsMap.values.toList();
        
        appLog('[CACHE_PERSIST] === PERSISTING ${cachedAccounts.length} ACCOUNTS TO DATABASE (${allAccountIds.length} unique IDs) ===');
        
        // Log what we're about to persist
        for (final ca in cachedAccounts) {
          final rawName = ca.rawData['Name'] ?? 'N/A';
          appLog('[CACHE_PERSIST] Caching account: id=${ca.id}, name=${ca.name}, rawDataName=$rawName, url=${ca.url}, notes=${ca.notes}');
        }
        
        // Delete old cached accounts first to prevent duplicates
        await _databaseService.deleteCachedAccountsForUser(widget.currentUsername!);
        await _databaseService.insertCachedAccounts(cachedAccounts);
        appLog('[CACHE_PERSIST] ✅ Persisted ${cachedAccounts.length} accounts to database');
      }

      // Convert API response to AccountTree nodes and persist
      await _convertAndPersistAccountTree(accountsData);
      return true;
    } catch (e) {
      appLog('Error loading and persisting account data: $e');
      _setState(() {
        _errorMessage = 'Failed to load accounts: $e';
      });
      return false;
    }
  }

  /// Convert Safeguard API response to AccountTree nodes and persist to database
  Future<void> _convertAndPersistAccountTree(
    AccountsDataResponse accountsData,
  ) async {
    if (widget.currentUsername == null) return;

    try {
      final accountTreeNodes = <AccountTree>[];
      int nodeId = 1;
      int sequenceOrder = 0; // Track original order from API

      // Build a lookup map of accountId -> full account details from the accounts list
      final accountDetailsMap = <String, Map<String, dynamic>>{};
      for (final account in accountsData.accounts) {
        if (account is Map<String, dynamic>) {
          final accountId = (account['Id'] ?? account['id'] ?? '').toString();
          if (accountId.isNotEmpty) {
            accountDetailsMap[accountId] = account;
            final name = account['Name'] ?? account['AccountName'] ?? 'Unknown';
            appLog('[TREE] Added account to map: key=$accountId, name=$name');
          }
        }
      }
      appLog('[TREE] Built account details map with ${accountDetailsMap.length} accounts: keys=${accountDetailsMap.keys.toList()}');

      // Convert tree data to AccountTree nodes
      if (accountsData.treeData?.containsKey('tree') ?? false) {
        final tree = accountsData.treeData!['tree'] as List;
        appLog('[TREE_CONVERT] === RAW TREE DATA FROM API ===');
        appLog('[TREE_CONVERT] Tree has ${tree.length} root nodes');
        
        // Log RAW JSON structure for debugging
        try {
          final treeJson = jsonEncode(tree);
          appLog('[TREE_CONVERT] RAW JSON: $treeJson');
        } catch (e) {
          appLog('[TREE_CONVERT] Could not encode tree to JSON: $e');
        }
        
        // Log the entire tree structure for debugging
        void logNode(Map<String, dynamic> node, String indent) {
          final name = node['folderName'] ?? node['Name'] ?? 'Unknown';
          final hasFolder = node.containsKey('folderId');
          final hasFolderName = node.containsKey('folderName');
          final hasId = node.containsKey('Id');
          final hasChildren = (node['children'] as List?)?.isNotEmpty ?? false;
          final hasChildrenList = node.containsKey('children') ? (node['children'] as List?)?.length ?? 0 : 0;
          appLog('[TREE_CONVERT] $indent- $name (keys=${node.keys.toList()}, folderId=$hasFolder, folderName=$hasFolderName, Id=$hasId, children=$hasChildrenList)');
          
          if (hasChildren) {
            final children = node['children'] as List;
            for (final child in children) {
              if (child is Map<String, dynamic>) {
                logNode(child, '$indent  ');
              }
            }
          }
        }
        
        for (final rootNode in tree) {
          if (rootNode is Map<String, dynamic>) {
            logNode(rootNode, '');
          }
        }

        void processNode(Map<String, dynamic> node, String? parentId) {
          sequenceOrder++; // Increment to preserve order
          // Determine if this is a folder
          // A node is a folder if it has folderId OR folderName (folder indicators take priority over Id)
          final hasFolderId = node.containsKey('folderId');
          final hasFolderName = node.containsKey('folderName');
          final hasAccountId = node.containsKey('Id');
          final hasChildren =
              node.containsKey('children') &&
              (node['children'] as List?)?.isNotEmpty == true;

          // CRITICAL: Folder type indicators (folderId, folderName) take priority over Id field
          // A folder can have an Id field (folder ID), but folderName/folderId indicate folder type
          final isFolder =
              hasFolderId ||
              hasFolderName ||
              (hasChildren && !hasAccountId);

          // Extract name with multiple fallbacks
          String name;
          if (isFolder) {
            name =
                (node['folderName'] ??
                        node['Name'] ??
                        node['Folder'] ??
                        'Folder')
                    .toString()
                    .trim();
            if (name.isEmpty) name = 'Unnamed Folder';
          } else {
            name =
                (node['Name'] ??
                        node['AccountName'] ??
                        node['folderName'] ??
                        node['Title'] ??
                        'Account')
                    .toString()
                    .trim();
            if (name.isEmpty) name = 'Unnamed Account';
          }

          appLog(
            '[DEBUG] processNode: nodeKeys=${node.keys.toList()}, isFolder=$isFolder, name="$name", children.count=${(node['children'] as List?)?.length ?? 0}',
          );

          // Extract account ID - try multiple key variations (case-insensitive)
          final accountIdValue = isFolder
              ? null
              : int.tryParse(
                  (node['Id'] ??
                          node['id'] ??
                          node['AccountId'] ??
                          node['accountId'] ??
                          node['EnterpriseAccountId'] ??
                          node['enterpriseAccountId'])
                      ?.toString() ??
                  '',
                );

          appLog('[TREE] Account ID extraction for "$name": raw ID=${node['Id']}, lowercase id=${node['id']}, enterpriseAccountId=${node['enterpriseAccountId']}, parsed value=$accountIdValue');

          // For account nodes, look up full account details and store for offline access
          Map<String, dynamic>? accountDataMap;
          if (!isFolder && accountIdValue != null) {
            final accountIdStr = accountIdValue.toString();
            appLog('[TREE] Looking up account ID: $accountIdStr in map with keys: ${accountDetailsMap.keys.toList()}');
            // First try to get from the accounts details map
            if (accountDetailsMap.containsKey(accountIdStr)) {
              accountDataMap = Map<String, dynamic>.from(accountDetailsMap[accountIdStr]!);
              appLog('[TREE] ✓ Found account details for ID $accountIdStr: Name=${accountDataMap['Name']}, AccountName=${accountDataMap['AccountName']}');
            } else {
              appLog('[TREE] ✗ Account ID $accountIdStr NOT found in accountDetailsMap!');
              // If not found in details map, create from tree node (fallback)
              accountDataMap = <String, dynamic>{
                'Name': node['Name'] ?? name,
                'AccountName':
                    node['AccountName'] ?? node['Name'] ?? 'Unknown Account',
                'Url': node['Url'] ?? '',
                'Notes': node['Notes'] ?? '',
                'HasPassword': node['HasPassword'] ?? false,
                'Id': accountIdValue,
                'EnterpriseAccountId': accountIdValue,
                ...node,
              };
            }
          }

          final treeNode = AccountTree(
            id: nodeId,
            username: widget.currentUsername!,
            name: name,
            isFolder: isFolder,
            parentId: parentId,
            accountId: accountIdValue?.toString(),
            syncedAt: DateTime.now(),
            accountData: accountDataMap,
            sequenceOrder: sequenceOrder,
          );
          accountTreeNodes.add(treeNode);
          nodeId++;

          // Process children recursively
          if (node.containsKey('children') && node['children'] is List) {
            final children = node['children'] as List;
            for (final child in children) {
              if (child is Map<String, dynamic>) {
                processNode(child, treeNode.id.toString());
              }
            }
          }
        }

        for (final rootNode in tree) {
          if (rootNode is Map<String, dynamic>) {
            processNode(rootNode, null);
          }
        }
      }

      // CRITICAL: Add any accounts from the flat list that aren't in the tree structure
      // This ensures all accounts appear in offline tree view
      final accountIdsInTree = accountTreeNodes
          .where((node) => !node.isFolder && node.accountId != null)
          .map((node) => node.accountId)
          .toSet();
      appLog('[TREE] Accounts in tree structure: $accountIdsInTree');
      
      for (final account in accountsData.accounts) {
        if (account is Map<String, dynamic>) {
          final accountId = (account['Id'] ?? account['id'] ?? '').toString();
          if (accountId.isNotEmpty && !accountIdsInTree.contains(accountId)) {
            // This account is not in the tree - add it as a child of the root folder
            appLog('[TREE] Adding account not in tree: id=$accountId, name=${account['Name']}');
            
            // Find root folder node (the Unternehmens-Vault or main folder)
            int? rootFolderId;
            for (final node in accountTreeNodes) {
              if (node.isFolder && node.parentId == null) {
                rootFolderId = node.id;
                break;
              }
            }
            
            if (rootFolderId != null) {
              nodeId++;
              final accountNode = AccountTree(
                id: nodeId,
                username: widget.currentUsername!,
                name: account['Name'] ?? account['AccountName'] ?? 'Unknown',
                isFolder: false,
                parentId: rootFolderId.toString(),
                accountId: accountId,
                syncedAt: DateTime.now(),
                accountData: account,
                sequenceOrder: (accountTreeNodes.length + 1),
              );
              accountTreeNodes.add(accountNode);
              appLog('[TREE] ✓ Added missing account node: ${accountNode.name}');
            }
          }
        }
      }
      
      // CRITICAL: Also persist all accounts to CachedAccounts table for offline access
      // Extract all account nodes (non-folder) from the tree
      final cachedAccountsList = <CachedAccount>[];
      for (final node in accountTreeNodes) {
        if (!node.isFolder && node.accountId != null && node.accountData != null) {
          try {
            final accountData = node.accountData!;
            final accountId = node.accountId!;
            final name = accountData['Name'] ?? accountData['AccountName'] ?? node.name;
            final url = accountData['Url']?.toString();
            final notes = accountData['Notes']?.toString();
            
            final cachedAccount = CachedAccount(
              id: accountId,
              username: widget.currentUsername!,
              name: name.toString(),
              accountName: accountData['AccountName']?.toString(),
              url: url,
              notes: notes,
              hasPassword: accountData['HasPassword'] ?? false,
              endpoint: accountsData.endpoint,
              cachedAt: DateTime.now(),
              rawData: accountData,
            );
            cachedAccountsList.add(cachedAccount);
            appLog('[TREE_PERSIST] Adding account to CachedAccounts: id=$accountId, name=$name, url=$url, notes=$notes');
          } catch (e) {
            appLog('[TREE_PERSIST] ⚠️ Error creating CachedAccount from tree node: $e');
          }
        }
      }
      
      // Persist all accounts to CachedAccounts table
      if (cachedAccountsList.isNotEmpty) {
        await _databaseService.deleteCachedAccountsForUser(widget.currentUsername!);
        await _databaseService.insertCachedAccounts(cachedAccountsList);
        appLog('[TREE_PERSIST] ✅ Persisted ${cachedAccountsList.length} accounts to CachedAccounts table');
      }
      
      // Log all nodes being persisted (for debugging folder structure)
      appLog('[TREE_PERSIST] === PERSISTING ${accountTreeNodes.length} TREE NODES ===');
      for (final node in accountTreeNodes) {
        if (node.isFolder) {
          appLog('[TREE_PERSIST]   FOLDER: id=${node.id}, name=${node.name}, parentId=${node.parentId}');
        } else {
          appLog('[TREE_PERSIST]   ACCOUNT: id=${node.id}, name=${node.name}, accountId=${node.accountId}, parentId=${node.parentId}');
        }
      }
      
      // Delete old tree data and insert new nodes
      await _databaseService.deleteAccountTreeForUser(widget.currentUsername!);
      if (accountTreeNodes.isNotEmpty) {
        await _databaseService.insertAccountTreeNodes(accountTreeNodes);
      }

      appLog('[TREE_PERSIST] ✅ Successfully persisted ${accountTreeNodes.length} tree nodes (${accountTreeNodes.where((n) => n.isFolder).length} folders, ${accountTreeNodes.where((n) => !n.isFolder).length} accounts) + ${cachedAccountsList.length} cached accounts');
    } catch (e) {
      appLog('Error converting and persisting tree: $e');
      rethrow;
    }
  }

  Future<void> _loadAccountData() async {
    _setState(() {
      _isLoading = true;
      _errorMessage = null;
    });

    try {
      final accountsData = await _safeguardService.getAccountsData();

      // Build in-memory account lookup map (handles empty lists)
      if (accountsData.accounts.isNotEmpty) {
        _populateAccountsMap(accountsData.accounts, accountsData.endpoint, treeData: accountsData.treeData);
      }

      // Save accounts to database for offline access
      if (widget.currentUsername != null) {
        // CRITICAL: Collect ALL accounts from both flat list AND tree structure
        final allAccountIds = <String>{};
        final cachedAccountsMap = <String, CachedAccount>{};
        
        // Add from flat accounts list
        for (final acc in accountsData.accounts) {
          if (acc is Map<String, dynamic>) {
            final ca = CachedAccount.fromApiData(
              acc,
              widget.currentUsername!,
              accountsData.endpoint,
            );
            allAccountIds.add(ca.id);
            cachedAccountsMap[ca.id] = ca;
          }
        }
        
        // Add from tree structure (for accounts only in tree, not in flat list)
        if (accountsData.treeData?.containsKey('tree') ?? false) {
          _collectAccountsFromTreeForCaching(
            accountsData.treeData!['tree'] as List,
            cachedAccountsMap,
            allAccountIds,
            accountsData,
          );
        }
        
        final cachedAccounts = cachedAccountsMap.values.toList();
        
        // Log what we're caching
        appLog('[ACCOUNTS] === CACHING DEBUG (Total: ${cachedAccounts.length}) ===');
        for (final ca in cachedAccounts.take(5)) {
          appLog('[ACCOUNTS] Caching account: id=${ca.id}, name=${ca.name}, url=${ca.url}, notes=${ca.notes}');
        }
        
        // Delete old cached accounts first to prevent duplicates
        await _databaseService.deleteCachedAccountsForUser(widget.currentUsername!);
        await _databaseService.insertCachedAccounts(cachedAccounts);
        appLog('[ACCOUNTS] Saved ${cachedAccounts.length} accounts to database (${allAccountIds.length} unique IDs)');
      }

      // Also persist tree structure for offline use
      appLog('[DEBUG] _loadAccountData: Persisting tree to database...');
      await _convertAndPersistAccountTree(accountsData);

      _setState(() {
        _accountsData = accountsData;
        _isLoading = false;
        // Expand the root folder by default
        _expandedNodes['root'] = true;
      });
    } catch (e) {
      _setState(() {
        _errorMessage = 'Error loading accounts: $e';
        _isLoading = false;
      });
    }
  }

  /// Populate the in-memory accounts map for fast lookup during rendering
  void _populateAccountsMap(List<dynamic> accounts, String endpoint, {Map<String, dynamic>? treeData}) {
    _accountsById.clear();
    
    // First, add all accounts from the flat list
    for (final account in accounts) {
      if (account is Map<String, dynamic>) {
        final id = (account['Id'] ?? account['id'] ?? '').toString();
        if (id.isNotEmpty) {
          _accountsById[id] = account;
          appLog(
            '[ACCOUNTS] Mapped account: id=$id, name=${account['Name'] ?? account['name']}',
          );
        }
      }
    }
    
    // CRITICAL: If tree data exists, also collect accounts from tree structure
    // This ensures tree-only accounts (like newly added ones) are included
    if (treeData?.containsKey('tree') ?? false) {
      _collectAccountsFromTreeForAccountMap(treeData!['tree'] as List);
    }
    
    appLog('[ACCOUNTS] Built [${_accountsById.length}] accounts in memory map');
  }

  /// Collect accounts from tree structure and add to _accountsById map
  /// This ensures tree-only accounts are available for persistence and display
  void _collectAccountsFromTreeForAccountMap(List<dynamic> nodes) {
    for (final node in nodes) {
      if (node is! Map<String, dynamic>) continue;
      
      // Check if this node represents an account (has Id and is not just a folder)
      final hasAccountId = node.containsKey('Id') || node.containsKey('id') || node.containsKey('AccountId');
      if (hasAccountId) {
        final accountId = (node['Id'] ?? node['id'] ?? node['AccountId'])?.toString();
        if (accountId != null && !_accountsById.containsKey(accountId)) {
          // This account is in tree but not in flat list - add it
          appLog('[TREE_MAP] Adding tree-only account: id=$accountId, name=${node['Name']}');
          _accountsById[accountId] = node;
        }
      }
      
      // Recurse into children
      if (node['children'] is List) {
        _collectAccountsFromTreeForAccountMap(node['children'] as List<dynamic>);
      }
    }
  }

}
