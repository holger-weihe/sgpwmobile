part of '../account_passwords_screen.dart';

/// Account cards, the account list, the tree view and the account details dialog.
extension _VaultCards on _AccountPasswordsScreenState {
  void _showAccountDetailsDialog(Map<String, dynamic> account) {
    bool localShowPassword = false;
    String? copiedNotification; // Track copy notification
    
    showDialog(
      context: context,
      barrierDismissible: true,
      builder: (BuildContext context) {
        return StatefulBuilder(
          builder: (BuildContext context, StateSetter setDialogState) {
            return Dialog(
              shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12)),
              child: Container(
                constraints: const BoxConstraints(maxWidth: 600, maxHeight: 800),
                child: Column(
                  children: [
                    Container(
                      padding: const EdgeInsets.all(16),
                      decoration: BoxDecoration(
                        color: Colors.blue.shade50,
                        borderRadius: const BorderRadius.only(
                          topLeft: Radius.circular(12),
                          topRight: Radius.circular(12),
                        ),
                      ),
                      child: Row(
                        mainAxisAlignment: MainAxisAlignment.spaceBetween,
                        children: [
                          Expanded(
                            child: Text(
                              account['Name'] ?? account['AccountName'] ?? 'Account Details',
                              style: const TextStyle(
                                fontSize: 18,
                                fontWeight: FontWeight.bold,
                                color: Colors.blue,
                              ),
                              overflow: TextOverflow.ellipsis,
                            ),
                          ),
                          IconButton(
                            icon: const Icon(Icons.close),
                            onPressed: () => Navigator.pop(context),
                          ),
                        ],
                      ),
                    ),
                    Expanded(
                      child: Stack(
                        children: [
                          SingleChildScrollView(
                            padding: const EdgeInsets.all(16),
                            child: _buildAccountCardWithLocalState(
                              account,
                              'dialog_account_${account['Id']}',
                              context,
                              localShowPassword ?? false,
                              (show) {
                                setDialogState(() {
                                  localShowPassword = show;
                                });
                              },
                              (String field) {
                                // Show copy notification
                                setDialogState(() {
                                  copiedNotification = field;
                                });
                                // Hide after 2 seconds
                                Future.delayed(const Duration(seconds: 2), () {
                                  setDialogState(() {
                                    copiedNotification = null;
                                  });
                                });
                              },
                            ),
                          ),
                          // Copy notification overlay
                          if (copiedNotification != null)
                            Positioned(
                              bottom: 16,
                              left: 16,
                              right: 16,
                              child: Container(
                                padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
                                decoration: BoxDecoration(
                                  color: Colors.grey.shade800,
                                  borderRadius: BorderRadius.circular(8),
                                ),
                                child: Row(
                                  mainAxisSize: MainAxisSize.min,
                                  children: [
                                    const Icon(Icons.check_circle, color: Colors.white, size: 20),
                                    const SizedBox(width: 12),
                                    Text(
                                      'Copied to clipboard',
                                      style: const TextStyle(color: Colors.white, fontSize: 14),
                                    ),
                                  ],
                                ),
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
        );
      },
    );
  }

  Widget _buildAccountListSection() {
    final accounts = _getFlatAccountList();
    
    return Card(
      margin: const EdgeInsets.symmetric(horizontal: 8, vertical: 8),
      child: ExpansionTile(
        initiallyExpanded: _accountListExpanded,
        onExpansionChanged: (expanded) {
          _setState(() {
            _accountListExpanded = expanded;
          });
        },
        title: Row(
          children: [
            const Icon(Icons.format_list_bulleted, size: 20),
            const SizedBox(width: 12),
            Expanded(
              child: Text(
                'Account List (${accounts.length})',
                style: const TextStyle(fontWeight: FontWeight.w600, fontSize: 16),
              ),
            ),
            // Sort buttons in trailing
            IconButton(
              icon: Icon(
                Icons.arrow_upward,
                size: 18,
                color: _sortOrder == 'asc' ? Colors.blue : Colors.grey,
              ),
              onPressed: () => _toggleSortOrder('asc'),
              tooltip: 'Sort A→Z',
              constraints: const BoxConstraints(),
              padding: const EdgeInsets.symmetric(horizontal: 4),
            ),
            IconButton(
              icon: Icon(
                Icons.arrow_downward,
                size: 18,
                color: _sortOrder == 'desc' ? Colors.blue : Colors.grey,
              ),
              onPressed: () => _toggleSortOrder('desc'),
              tooltip: 'Sort Z→A',
              constraints: const BoxConstraints(),
              padding: const EdgeInsets.symmetric(horizontal: 4),
            ),
          ],
        ),
        children: [
          if (accounts.isEmpty)
            Padding(
              padding: const EdgeInsets.all(24),
              child: Text(
                _searchQuery.isNotEmpty
                    ? 'No accounts match your search'
                    : 'No accounts available',
                style: TextStyle(color: Colors.grey.shade600),
                textAlign: TextAlign.center,
              ),
            )
          else
            ListView.builder(
              shrinkWrap: true,
              physics: const NeverScrollableScrollPhysics(),
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
              itemCount: accounts.length,
              itemBuilder: (context, index) {
                final account = accounts[index];
                final accountName =
                    account['Name'] ?? account['AccountName'] ?? 'Unknown';
                
                // Check if account is expired
                var expirationDateStr = account['ExpirationDate'] as String?;
                final expirationDate = expirationDateStr != null ? DateTime.tryParse(expirationDateStr) : null;
                final isAccountExpired = expirationDate != null && DateTime.now().isAfter(expirationDate);
                
                return ListTile(
                  leading: isAccountExpired
                      ? Tooltip(
                          message: 'Account expired on ${formatDateTime(expirationDate)}',
                          child: Icon(Icons.warning, size: 18, color: Colors.red.shade700),
                        )
                      : Icon(Icons.lock, size: 18, color: Colors.blue.shade700),
                  title: Text(
                    accountName,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                  ),
                  trailing: const Icon(Icons.chevron_right, size: 18),
                  onTap: () => _showAccountDetailsDialog(account),
                  contentPadding: const EdgeInsets.symmetric(horizontal: 8),
                );
              },
            ),
        ],
      ),
    );
  }

  Widget _buildAccountCard(Map<String, dynamic> account, String accountKey) {
    appLog('[ACCOUNT_CARD] Rendering account card with data: ${account.keys.toList()}');
    appLog('[ACCOUNT_CARD] Full account object: $account');
    
    final name = account['Name'] ?? 'Unknown';
    final accountName = account['AccountName'] ?? 'Unknown Account';
    final url = account['Url'] ?? account['URL'] ?? '';
    final notes = account['Notes'] ?? '';
    final hasPassword = account['HasPassword'] ?? false;
    final accountId = account['Id']?.toString() ?? '';
    
    // Extract date information
    var createdDateStr = account['CreatedDate'] as String?;
    var expirationDateStr = account['ExpirationDate'] as String?;
    
    appLog('[ACCOUNT_CARD] Initial date extraction: createdDateStr=$createdDateStr, expirationDateStr=$expirationDateStr');
    
    // If dates are missing, try to look them up from _accountsById (works for both online and offline)
    if ((createdDateStr == null || expirationDateStr == null) && accountId.isNotEmpty) {
      appLog('[ACCOUNT_CARD] Dates missing, looking up in _accountsById for accountId=$accountId');
      if (_accountsById.containsKey(accountId)) {
        final cachedAccountData = _accountsById[accountId];
        if (cachedAccountData != null) {
          if (createdDateStr == null) {
            createdDateStr = cachedAccountData['CreatedDate'] as String?;
            appLog('[ACCOUNT_CARD] Found CreatedDate from _accountsById: $createdDateStr');
          }
          if (expirationDateStr == null) {
            expirationDateStr = cachedAccountData['ExpirationDate'] as String?;
            appLog('[ACCOUNT_CARD] Found ExpirationDate from _accountsById: $expirationDateStr');
          }
        }
      }
      
      // Additional fallback: search in _accountsData if dates still missing (for online tree view accounts)
      if ((createdDateStr == null || expirationDateStr == null) && _accountsData != null) {
        appLog('[ACCOUNT_CARD] Dates still missing, searching in _accountsData for accountId=$accountId');
        try {
          final accountFromApi = _accountsData!.accounts
              .cast<Map<String, dynamic>>()
              .firstWhere(
                (acc) {
                  final accId = acc['Id']?.toString() ?? acc['id']?.toString();
                  return accId == accountId;
                },
                orElse: () => <String, dynamic>{},
              );
          
          if (accountFromApi.isNotEmpty) {
            if (createdDateStr == null) {
              createdDateStr = accountFromApi['CreatedDate'] as String?;
              appLog('[ACCOUNT_CARD] Found CreatedDate from _accountsData: $createdDateStr');
            }
            if (expirationDateStr == null) {
              expirationDateStr = accountFromApi['ExpirationDate'] as String?;
              appLog('[ACCOUNT_CARD] Found ExpirationDate from _accountsData: $expirationDateStr');
            }
          }
        } catch (e) {
          appLog('[ACCOUNT_CARD] Error searching _accountsData: $e');
        }
      }
    }
    
    // Fallback: check for dates in nested accountData field (from offline tree nodes)
    if ((createdDateStr == null || expirationDateStr == null) && account.containsKey('accountData')) {
      final accountData = account['accountData'];
      if (accountData is Map<String, dynamic>) {
        if (createdDateStr == null) {
          createdDateStr = accountData['CreatedDate'] as String?;
          if (createdDateStr != null) appLog('[ACCOUNT_CARD] Found CreatedDate from nested accountData: $createdDateStr');
        }
        if (expirationDateStr == null) {
          expirationDateStr = accountData['ExpirationDate'] as String?;
          if (expirationDateStr != null) appLog('[ACCOUNT_CARD] Found ExpirationDate from nested accountData: $expirationDateStr');
        }
      }
    }
    
    final createdDate = createdDateStr != null ? DateTime.tryParse(createdDateStr) : null;
    final expirationDate = expirationDateStr != null ? DateTime.tryParse(expirationDateStr) : null;
    final isAccountExpired = expirationDate != null && DateTime.now().isAfter(expirationDate);
    
    appLog('[ACCOUNT_CARD] Expiration check: accountId="$accountId", expirationDateStr="$expirationDateStr", expirationDate=$expirationDate, isAccountExpired=$isAccountExpired, now=${DateTime.now()}, expiredCheck=${expirationDate != null ? (DateTime.now().isAfter(expirationDate) ? "YES-EXPIRED" : "NO-NOT-YET") : "NO-DATE"}');
    
    appLog('[ACCOUNT_CARD] Extracted: name=$name, accountName=$accountName, url="$url", notes="$notes", hasPassword=$hasPassword, accountId="$accountId"');
    appLog('[ACCOUNT_CARD] Dates: created=$createdDate, expiration=$expirationDate, isExpired=$isAccountExpired');
    appLog('[ACCOUNT_CARD] _passwordCache keys available: ${_passwordCache.keys.toList()}');
    appLog('[ACCOUNT_CARD] Looking for accountId="$accountId" in cache: ${_passwordCache.containsKey(accountId)}');
    if (_passwordCache.containsKey(accountId)) {
      appLog('[ACCOUNT_CARD] Found in cache: ${_redactCacheEntry(_passwordCache[accountId])}');
    }

    // If this account has a password and we need to load it, do it now
    if (hasPassword && !_passwordCache.containsKey(accountId)) {
      appLog('[ACCOUNT_CARD] Attempting to fetch password for accountId="$accountId"');
      _fetchPasswordIfNeeded(account);
    } else if (!hasPassword) {
      appLog('[ACCOUNT_CARD] Account has no password (hasPassword=$hasPassword)');
    } else if (_passwordCache.containsKey(accountId)) {
      appLog('[ACCOUNT_CARD] Password already cached for accountId="$accountId"');
    }

    final passwordData = _passwordCache[accountId] ?? {};
    final passwordRaw = passwordData['Password'] ?? passwordData['password'] ?? '';
    
    // Expiry is shown from the account's ExpirationDate, not encoded in the password
    final String password = passwordRaw;
    
    // 'account_expired' status marks an expired account with no usable password
    final isAccountExpiredStatus = passwordData['status'] == 'account_expired';
    final isPasswordExpired = isAccountExpiredStatus;
    
    final isLoading =
        passwordData['status'] == 'loading' ||
        (hasPassword && password.isEmpty && 
         !passwordData.containsKey('error') &&
         passwordData['status'] != 'offline' &&
         !isPasswordExpired);
    final showPassword = _passwordVisibility[accountId] ?? false;
    
    appLog('[ACCOUNT_CARD] Password status: isLoading=$isLoading, hasPassword=$hasPassword, password.isEmpty=${password.isEmpty}, passwordData.keys=${passwordData.keys.toList()}, isPasswordExpired=$isPasswordExpired');

    return Container(
      margin: const EdgeInsets.symmetric(horizontal: 0, vertical: 4),
      decoration: BoxDecoration(
        border: Border.all(color: Colors.grey.shade300),
        borderRadius: BorderRadius.circular(8),
        color: Colors.white,
      ),
      child: ExpansionTile(
        key: ValueKey('$accountKey:${_searchQuery.hashCode}'),
        initiallyExpanded: account['_searchMatched'] ?? false,
        title: Row(
          mainAxisSize: MainAxisSize.max,
          children: [
            if (isAccountExpired)
              Tooltip(
                message: 'Account expired on ${formatDateTime(expirationDate)}',
                child: Icon(Icons.warning, size: 18, color: Colors.red.shade700),
              )
            else
              Icon(Icons.lock, size: 18, color: Colors.blue.shade700),
            const SizedBox(width: 12),
            Expanded(
              child: Text(
                name,
                style: const TextStyle(
                  fontWeight: FontWeight.bold,
                  fontSize: 14,
                ),
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
              ),
            ),
          ],
        ),
        children: [
          Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                // Entry Details Section
                Text(
                  'Entry Details',
                  style: TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w700,
                    color: Colors.grey.shade700,
                  ),
                ),
                const SizedBox(height: 8),
                _buildDetailRow('Account Name', accountName),
                const SizedBox(height: 8),
                if (url.isNotEmpty)
                  _buildDetailRow('URL', url)
                else
                  _buildDetailRow('URL', '(Not set)'),
                const SizedBox(height: 8),
                if (notes.isNotEmpty)
                  _buildDetailRow('Notes', notes)
                else
                  _buildDetailRow('Notes', '(Not set)'),
                const SizedBox(height: 8),
                if (createdDate != null)
                  _buildDetailRow('Created', formatDateTime(createdDate))
                else
                  _buildDetailRow('Created', '(Not available)'),
                const SizedBox(height: 8),
                if (expirationDate != null)
                  _buildDetailRow(
                    'Expiration',
                    formatDateTime(expirationDate),
                    isWarning: isAccountExpired,
                  )
                else
                  _buildDetailRow('Expiration', '(No expiration)'),
                if (hasPassword)
                  const SizedBox(height: 16)
                else
                  const SizedBox(height: 0),
                if (hasPassword) ...[
                  if (isLoading)
                    Padding(
                      padding: const EdgeInsets.symmetric(vertical: 8),
                      child: Row(
                        children: [
                          SizedBox(
                            width: 16,
                            height: 16,
                            child: CircularProgressIndicator(
                              strokeWidth: 2,
                              valueColor: AlwaysStoppedAnimation<Color>(
                                Colors.blue.shade700,
                              ),
                            ),
                          ),
                          const SizedBox(width: 8),
                          Text(
                            'Loading password...',
                            style: TextStyle(
                              fontSize: 12,
                              color: Colors.grey.shade500,
                              fontStyle: FontStyle.italic,
                            ),
                          ),
                        ],
                      ),
                    )
                  else if (password.isNotEmpty) ...[
                    Row(
                      children: [
                        IconButton(
                          icon: Icon(
                            showPassword
                                ? Icons.visibility_off
                                : Icons.visibility,
                            size: 18,
                            color: Colors.blue.shade700,
                          ),
                          onPressed: () => _togglePasswordVisibility(accountId),
                          padding: EdgeInsets.zero,
                          constraints: const BoxConstraints(),
                        ),
                        const SizedBox(width: 4),
                        IconButton(
                          icon: Icon(Icons.content_copy, size: 16, color: Colors.grey.shade600),
                          onPressed: () => _copyToClipboard(password),
                          padding: const EdgeInsets.all(0),
                          constraints: const BoxConstraints(),
                          tooltip: 'Copy to clipboard',
                        ),
                        const SizedBox(width: 4),
                        Text(
                          'Password',
                          style: TextStyle(
                            fontSize: 12,
                            fontWeight: FontWeight.w600,
                            color: Colors.grey.shade600,
                          ),
                        ),
                      ],
                    ),
                    const SizedBox(height: 4),
                    Container(
                      width: double.infinity,
                      padding: const EdgeInsets.all(12),
                      decoration: BoxDecoration(
                        color: Colors.grey.shade50,
                        borderRadius: BorderRadius.circular(4),
                        border: Border.all(color: Colors.grey.shade200),
                      ),
                      child: showPassword
                          ? RichText(
                              text: TextSpan(
                                children: buildColoredPasswordSpans(password),
                              ),
                              maxLines: 3,
                              overflow: TextOverflow.ellipsis,
                            )
                          : Text(
                              maskPassword(password),
                              style: const TextStyle(
                                fontSize: 13,
                                fontFamily: 'monospace',
                              ),
                              maxLines: 3,
                              overflow: TextOverflow.ellipsis,
                            ),
                    ),
                    const SizedBox(height: 12),
                    Container(
                      width: double.infinity,
                      padding: const EdgeInsets.all(8),
                      decoration: BoxDecoration(
                        color: Colors.blue.shade50,
                        borderRadius: BorderRadius.circular(4),
                        border: Border.all(color: Colors.blue.shade100),
                      ),
                      child: Wrap(
                        spacing: 8,
                        runSpacing: 4,
                        children: [
                          buildColorLegendItem('Numbers', Colors.orange),
                          buildColorLegendItem('Special', Colors.blue),
                          buildColorLegendItem('Upper', Colors.black),
                          buildColorLegendItem('Lower', Colors.red),
                        ],
                      ),
                    ),
                    const SizedBox(height: 12),
                  ] else if (passwordData.containsKey('error')) ...[
                    Text(
                      'Error loading password: ${passwordData['error']}',
                      style: TextStyle(
                        fontSize: 12,
                        color: Colors.red.shade600,
                      ),
                    ),
                  ] else if (password.isEmpty && passwordData['status'] == 'offline') ...[
                    Container(
                      width: double.infinity,
                      padding: const EdgeInsets.all(12),
                      decoration: BoxDecoration(
                        color: Colors.amber.shade50,
                        borderRadius: BorderRadius.circular(4),
                        border: Border.all(color: Colors.amber.shade200),
                      ),
                      child: Row(
                        children: [
                          Icon(
                            Icons.info_outline,
                            size: 16,
                            color: Colors.amber.shade700,
                          ),
                          const SizedBox(width: 8),
                          Expanded(
                            child: Text(
                              'Password not available. No cached password for this account.',
                              style: TextStyle(
                                fontSize: 12,
                                color: Colors.amber.shade700,
                              ),
                            ),
                          ),
                        ],
                      ),
                    ),
                  ],
                ],
              ],
            ),
          ),
        ],
      ),
    );
  }

  /// Build account card with local visibility state (for dialogs)
  Widget _buildAccountCardWithLocalState(
    Map<String, dynamic> account,
    String accountKey,
    BuildContext dialogContext,
    bool localShowPassword,
    Function(bool) onShowPasswordChanged,
    Function(String) onCopied,
  ) {
    appLog('[ACCOUNT_CARD_LOCAL] Rendering account card with local state');
    
    final name = account['Name'] ?? 'Unknown';
    final accountName = account['AccountName'] ?? 'Unknown Account';
    final url = account['Url'] ?? '';
    final notes = account['Notes'] ?? '';
    final hasPassword = account['HasPassword'] ?? false;
    final accountId = account['Id']?.toString() ?? '';

    // Extract date information
    var createdDateStr = account['CreatedDate'] as String?;
    var expirationDateStr = account['ExpirationDate'] as String?;
    
    // If dates are missing and we're in offline mode, try to look them up from _accountsById
    if ((createdDateStr == null || expirationDateStr == null) && _isOfflineMode && accountId.isNotEmpty) {
      appLog('[ACCOUNT_CARD_LOCAL] Dates missing, looking up in _accountsById for accountId=$accountId');
      if (_accountsById.containsKey(accountId)) {
        final cachedAccountData = _accountsById[accountId];
        if (cachedAccountData != null) {
          if (createdDateStr == null) {
            createdDateStr = cachedAccountData['CreatedDate'] as String?;
            appLog('[ACCOUNT_CARD_LOCAL] Found CreatedDate from _accountsById: $createdDateStr');
          }
          if (expirationDateStr == null) {
            expirationDateStr = cachedAccountData['ExpirationDate'] as String?;
            appLog('[ACCOUNT_CARD_LOCAL] Found ExpirationDate from _accountsById: $expirationDateStr');
          }
        }
      }
    }
    
    final createdDate = createdDateStr != null ? DateTime.tryParse(createdDateStr) : null;
    final expirationDate = expirationDateStr != null ? DateTime.tryParse(expirationDateStr) : null;
    final isAccountExpired = expirationDate != null && DateTime.now().isAfter(expirationDate);

    // If this account has a password and we need to load it, do it now
    if (hasPassword && !_passwordCache.containsKey(accountId)) {
      _fetchPasswordIfNeeded(account);
    }

    final passwordData = _passwordCache[accountId] ?? {};
    final passwordRaw = passwordData['Password'] ?? passwordData['password'] ?? '';
    
    // Expiry is shown from the account's ExpirationDate, not encoded in the password
    final String password = passwordRaw;
    
    // 'account_expired' status marks an expired account with no usable password
    final isAccountExpiredStatus = passwordData['status'] == 'account_expired';
    final isPasswordExpired = isAccountExpiredStatus;
    
    final isLoading =
        passwordData['status'] == 'loading' ||
        (hasPassword && password.isEmpty && 
         !passwordData.containsKey('error') &&
         passwordData['status'] != 'offline' &&
         !isPasswordExpired);

    return Container(
      margin: const EdgeInsets.symmetric(horizontal: 0, vertical: 4),
      decoration: BoxDecoration(
        border: Border.all(color: Colors.grey.shade300),
        borderRadius: BorderRadius.circular(8),
        color: Colors.white,
      ),
      child: ExpansionTile(
        key: ValueKey('$accountKey:${_searchQuery.hashCode}'),
        initiallyExpanded: true,
        title: Row(
          children: [
            Icon(Icons.lock, size: 18, color: Colors.blue.shade700),
            const SizedBox(width: 12),
            Expanded(
              child: Text(
                name,
                style: const TextStyle(
                  fontWeight: FontWeight.bold,
                  fontSize: 14,
                ),
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
              ),
            ),
          ],
        ),
        children: [
          Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                // Entry Details Section
                Text(
                  'Entry Details',
                  style: TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w700,
                    color: Colors.grey.shade700,
                  ),
                ),
                const SizedBox(height: 8),
                _buildDetailRow('Account Name', accountName, onCopied: onCopied),
                const SizedBox(height: 8),
                if (url.isNotEmpty)
                  _buildDetailRow('URL', url, onCopied: onCopied)
                else
                  _buildDetailRow('URL', '(Not set)', onCopied: onCopied),
                const SizedBox(height: 8),
                if (notes.isNotEmpty)
                  _buildDetailRow('Notes', notes, onCopied: onCopied)
                else
                  _buildDetailRow('Notes', '(Not set)', onCopied: onCopied),
                const SizedBox(height: 8),
                if (createdDate != null)
                  _buildDetailRow('Created', formatDateTime(createdDate), onCopied: onCopied)
                else
                  _buildDetailRow('Created', '(Not available)', onCopied: onCopied),
                const SizedBox(height: 8),
                if (expirationDate != null)
                  _buildDetailRow(
                    'Expiration',
                    formatDateTime(expirationDate),
                    isWarning: isAccountExpired,
                    onCopied: onCopied,
                  )
                else
                  _buildDetailRow('Expiration', '(No expiration)', onCopied: onCopied),
                if (hasPassword)
                  const SizedBox(height: 16)
                else
                  const SizedBox(height: 0),
                if (hasPassword) ...[
                  if (isLoading)
                    Padding(
                      padding: const EdgeInsets.symmetric(vertical: 8),
                      child: Row(
                        children: [
                          SizedBox(
                            width: 16,
                            height: 16,
                            child: CircularProgressIndicator(
                              strokeWidth: 2,
                              valueColor: AlwaysStoppedAnimation<Color>(
                                Colors.blue.shade700,
                              ),
                            ),
                          ),
                          const SizedBox(width: 8),
                          Text(
                            'Loading password...',
                            style: TextStyle(
                              fontSize: 12,
                              color: Colors.grey.shade500,
                              fontStyle: FontStyle.italic,
                            ),
                          ),
                        ],
                      ),
                    )
                  else if (password.isNotEmpty) ...[
                    Row(
                      children: [
                        IconButton(
                          icon: Icon(
                            localShowPassword
                                ? Icons.visibility_off
                                : Icons.visibility,
                            size: 18,
                            color: Colors.blue.shade700,
                          ),
                          onPressed: () => onShowPasswordChanged(!localShowPassword),
                          padding: EdgeInsets.zero,
                          constraints: const BoxConstraints(),
                        ),
                        const SizedBox(width: 4),
                        IconButton(
                          icon: Icon(Icons.content_copy, size: 16, color: Colors.grey.shade600),
                          onPressed: () {
                            Clipboard.setData(ClipboardData(text: password));
                            onCopied('password');
                          },
                          padding: const EdgeInsets.all(0),
                          constraints: const BoxConstraints(),
                          tooltip: 'Copy to clipboard',
                        ),
                        const SizedBox(width: 4),
                        Text(
                          'Password',
                          style: TextStyle(
                            fontSize: 12,
                            fontWeight: FontWeight.w600,
                            color: Colors.grey.shade600,
                          ),
                        ),
                      ],
                    ),
                    const SizedBox(height: 4),
                    Container(
                      width: double.infinity,
                      padding: const EdgeInsets.all(12),
                      decoration: BoxDecoration(
                        color: Colors.grey.shade50,
                        borderRadius: BorderRadius.circular(4),
                        border: Border.all(color: Colors.grey.shade200),
                      ),
                      child: localShowPassword
                          ? RichText(
                              text: TextSpan(
                                children: buildColoredPasswordSpans(password),
                              ),
                              maxLines: 3,
                              overflow: TextOverflow.ellipsis,
                            )
                          : Text(
                              maskPassword(password),
                              style: const TextStyle(
                                fontSize: 13,
                                fontFamily: 'monospace',
                              ),
                              maxLines: 3,
                              overflow: TextOverflow.ellipsis,
                            ),
                    ),
                    const SizedBox(height: 12),
                    Container(
                      width: double.infinity,
                      padding: const EdgeInsets.all(8),
                      decoration: BoxDecoration(
                        color: Colors.blue.shade50,
                        borderRadius: BorderRadius.circular(4),
                        border: Border.all(color: Colors.blue.shade100),
                      ),
                      child: Wrap(
                        spacing: 8,
                        runSpacing: 4,
                        children: [
                          buildColorLegendItem('Numbers', Colors.orange),
                          buildColorLegendItem('Special', Colors.blue),
                          buildColorLegendItem('Upper', Colors.black),
                          buildColorLegendItem('Lower', Colors.red),
                        ],
                      ),
                    ),
                    const SizedBox(height: 12),
                  ] else if (passwordData.containsKey('error')) ...[
                    Text(
                      'Error loading password: ${passwordData['error']}',
                      style: TextStyle(
                        fontSize: 12,
                        color: Colors.red.shade600,
                      ),
                    ),
                  ] else if (passwordData['status'] == 'offline') ...[
                    Container(
                      width: double.infinity,
                      padding: const EdgeInsets.all(8),
                      decoration: BoxDecoration(
                        color: Colors.orange.shade50,
                        borderRadius: BorderRadius.circular(4),
                        border: Border.all(color: Colors.orange.shade200),
                      ),
                      child: Row(
                        children: [
                          Icon(Icons.cloud_off, size: 18, color: Colors.orange.shade700),
                          const SizedBox(width: 8),
                          Expanded(
                            child: Text(
                              'Password not cached. Go online to view password.',
                              style: TextStyle(
                                fontSize: 12,
                                color: Colors.orange.shade700,
                              ),
                            ),
                          ),
                        ],
                      ),
                    ),
                  ],
                ],
              ],
            ),
          ),
        ],
      ),
    );
  }

  /// Build tree node widget (handles both folders and accounts)
  Widget _buildTreeNode(
    Map<String, dynamic> node,
    String nodeKey, {
    required int depth,
  }) {
    // Check if this is an account node
    if (_isAccount(node)) {
      // Handle offline account nodes (have _isOfflineAccount flag)
      if (node.containsKey('_isOfflineAccount') &&
          node['_isOfflineAccount'] == true) {
        appLog('[TREE] Rendering offline account node: id=${node['accountId']}, nodeKeys=${node.keys.toList()}');
        
        // Flatten accountData into node for display (merge nested fields to top level)
        final displayNode = Map<String, dynamic>.from(node);
        if (node.containsKey('accountData') && node['accountData'] is Map) {
          final accountData = node['accountData'] as Map<String, dynamic>;
          appLog('[TREE] BEFORE FLATTEN - displayNode.Url=${displayNode['Url']}, accountData.Url=${accountData['Url']}');
          appLog('[TREE] BEFORE FLATTEN - displayNode.Notes=${displayNode['Notes']}, accountData.Notes=${accountData['Notes']}');
          
          // Merge accountData fields into display node for easier access
          for (final entry in accountData.entries) {
            if (!displayNode.containsKey(entry.key)) {
              displayNode[entry.key] = entry.value;
            }
          }
          appLog('[TREE] AFTER FLATTEN - displayNode.Url=${displayNode['Url']}, displayNode.Notes=${displayNode['Notes']}');
          appLog('[TREE] Flattened accountData for offline node ${node['accountId']}: merged fields from accountData');
        }
        
        // Ensure 'Id' field is set for password cache lookup consistency
        if (!displayNode.containsKey('Id') && node.containsKey('accountId')) {
          displayNode['Id'] = node['accountId'];
          appLog('[TREE] Set displayNode[\'Id\'] = ${node['accountId']} (from accountId)');
        }
        
        return ConstrainedBox(
          constraints: const BoxConstraints(minWidth: 300, maxWidth: 600),
          child: Padding(
            padding: EdgeInsets.only(left: depth * 8.0),
            child: _buildAccountCard(displayNode, 'tree_account_$nodeKey'),
          ),
        );
      } else {
        // Handle online account nodes (from API, no _isOfflineAccount flag)
        appLog('[TREE] Rendering online account node: id=${node['Id'] ?? node['id']}, nodeKeys=${node.keys.toList()}');
        
        // For online accounts, merge tree node with full account data from API
        final displayNode = Map<String, dynamic>.from(node);
        
        // Extract account ID (can come from different keys - including enterpriseAccountId for nested accounts)
        String? accountId = node['Id']?.toString() ?? 
                            node['id']?.toString() ?? 
                            node['accountId']?.toString() ??
                            node['enterpriseAccountId']?.toString();
        
        appLog('[TREE] Online account merge attempt: accountId=$accountId, node.keys=${node.keys.toList()}, _accountsData=${_accountsData != null ? "SET" : "NULL"}, accounts.count=${_accountsData?.accounts.length ?? 0}');
        
        if (accountId != null && _accountsData != null) {
          try {
            // Find full account data in API response
            appLog('[TREE] Searching in ${_accountsData!.accounts.length} accounts for accountId=$accountId');
            final fullAccountData = _accountsData!.accounts
                .cast<Map<String, dynamic>>()
                .firstWhere(
                  (acc) {
                    final accId = acc['Id']?.toString() ?? acc['id']?.toString();
                    final matches = accId == accountId;
                    if (!matches) {
                      appLog('[TREE] Comparing: accId="$accId" vs target="$accountId" - NO MATCH');
                    }
                    return matches;
                  },
                  orElse: () => <String, dynamic>{},
                );
            
            if (fullAccountData.isNotEmpty) {
              appLog('[TREE] ✓ Found full account data for online account: id=$accountId, name=${fullAccountData['Name']}');
              
              // Merge all fields from full account data into display node
              for (final entry in fullAccountData.entries) {
                if (!displayNode.containsKey(entry.key)) {
                  displayNode[entry.key] = entry.value;
                }
              }
              
              appLog('[TREE] Merged online account data: Name=${fullAccountData['Name']}, CreatedDate=${fullAccountData['CreatedDate']}, ExpirationDate=${fullAccountData['ExpirationDate']}');
            } else {
              appLog('[TREE] ✗ Account not found in _accountsData.accounts for id=$accountId');
            }
          } catch (e) {
            appLog('[TREE] ✗ Error merging online account data: $e');
          }
        } else {
          appLog('[TREE] Skipping merge: accountId=${accountId != null ? "SET" : "NULL"}, _accountsData=${_accountsData != null ? "SET" : "NULL"}');
        }
        
        // Ensure 'Id' field is set for password cache lookup
        if (!displayNode.containsKey('Id') && accountId != null) {
          displayNode['Id'] = accountId;
          appLog('[TREE] Set displayNode[\'Id\'] = $accountId (from extracted accountId) for online account');
        }
        
        appLog('[TREE] Final displayNode before rendering: Id=${displayNode['Id']}, Name=${displayNode['Name']}, CreatedDate=${displayNode['CreatedDate']}, ExpirationDate=${displayNode['ExpirationDate']}');
        
        return ConstrainedBox(
          constraints: const BoxConstraints(minWidth: 300, maxWidth: 600),
          child: Padding(
            padding: EdgeInsets.only(left: depth * 8.0),
            child: _buildAccountCard(displayNode, 'tree_account_$nodeKey'),
          ),
        );
      }
    }

    // Check if this is a folder node
    if (_isFolder(node)) {
      // Extract folder name with multiple fallbacks
      final rawFolderName = node['folderName'];
      var folderName = (rawFolderName ?? '').toString().trim();

      // If still empty or "Unknown", try other fields
      if (folderName.isEmpty || folderName == 'Unknown') {
        for (final key in [
          'Folder',
          'folder',
          'name',
          'Name',
          'title',
          'Title',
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

      final displayName = folderName.isNotEmpty ? folderName : 'Unnamed Folder';
      final folderId = node['folderId'] ?? 'unknown';
      final children = _getNodeChildren(node);

      appLog(
        '[TREE] Rendering folder node: rawName=$rawFolderName, displayName=$displayName, id=$folderId, children.length=${children.length}',
      );

      // For folders with no children, still show them
      return ConstrainedBox(
        constraints: const BoxConstraints(minWidth: 300, maxWidth: 600),
        child: Container(
          margin: EdgeInsets.only(
            left: depth * 2.0,
            right: 4,
            top: 4,
            bottom: 4,
          ),
          decoration: BoxDecoration(
            border: Border.all(color: Colors.grey.shade200),
            borderRadius: BorderRadius.circular(8),
            color: Colors.grey.shade50,
          ),
          child: children.isEmpty
              ? ExpansionTile(
                  key: ValueKey('$nodeKey:${_searchQuery.hashCode}'),
                  initiallyExpanded: node['_searchMatched'] ?? false,
                  leading: Icon(
                    Icons.folder,
                    size: 20,
                    color: Colors.orange.shade600,
                  ),
                  title: Text(
                    displayName,
                    style: const TextStyle(
                      fontWeight: FontWeight.w600,
                      fontSize: 14,
                    ),
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                  ),
                  subtitle: const Text(
                    '(empty)',
                    style: TextStyle(fontSize: 11, color: Colors.grey),
                  ),
                  children: const [],
                )
              : ExpansionTile(
                  key: ValueKey('$nodeKey:${_searchQuery.hashCode}'),
                  initiallyExpanded: node['_searchMatched'] ?? false,
                  leading: Icon(
                    Icons.folder,
                    size: 20,
                    color: Colors.orange.shade600,
                  ),
                  title: Text(
                    displayName,
                    style: const TextStyle(
                      fontWeight: FontWeight.w600,
                      fontSize: 14,
                    ),
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                  ),
                  subtitle: Text(
                    '${children.length} item(s)',
                    style: TextStyle(fontSize: 11, color: Colors.grey.shade600),
                  ),
                  children: [
                    Padding(
                      padding: const EdgeInsets.all(8),
                      child: Column(
                        mainAxisSize: MainAxisSize.min,
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          ...children.asMap().entries.map((entry) {
                            appLog(
                              '[TREE] Processing child ${entry.key} of folder $folderName',
                            );
                            return _buildTreeNode(
                              entry.value,
                              '${nodeKey}_child_${entry.key}',
                              depth: depth + 1,
                            );
                          }),
                        ],
                      ),
                    ),
                  ],
                ),
        ),
      );
    }

    // Unknown node type
    appLog('[TREE] Unknown node type: $node');
    return SizedBox.shrink();
  }

  Widget _buildDetailRow(String label, String value, {Function(String)? onCopied, bool isWarning = false}) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          children: [
            IconButton(
              icon: Icon(Icons.content_copy, size: 16, color: Colors.grey.shade600),
              onPressed: () {
                _copyToClipboard(value);
                onCopied?.call(label);
              },
              padding: const EdgeInsets.all(0),
              constraints: const BoxConstraints(),
              tooltip: 'Copy to clipboard',
            ),
            const SizedBox(width: 4),
            Text(
              label,
              style: TextStyle(
                fontSize: 12,
                fontWeight: FontWeight.w600,
                color: isWarning ? Colors.red.shade700 : Colors.grey.shade600,
              ),
            ),
            if (isWarning) ...[
              const SizedBox(width: 4),
              Icon(
                Icons.warning,
                size: 14,
                color: Colors.red.shade700,
              ),
            ],
          ],
        ),
        const SizedBox(height: 4),
        Container(
          width: double.infinity,
          padding: const EdgeInsets.all(8),
          decoration: BoxDecoration(
            color: isWarning ? Colors.red.shade50 : Colors.grey.shade50,
            borderRadius: BorderRadius.circular(4),
            border: Border.all(color: isWarning ? Colors.red.shade200 : Colors.grey.shade200),
          ),
          child: SingleChildScrollView(
            scrollDirection: Axis.horizontal,
            child: Text(
              value,
              style: TextStyle(
                fontSize: 13,
                fontFamily: 'monospace',
                color: isWarning ? Colors.red.shade700 : Colors.black,
              ),
              maxLines: 3,
              overflow: TextOverflow.ellipsis,
            ),
          ),
        ),
      ],
    );
  }

}
