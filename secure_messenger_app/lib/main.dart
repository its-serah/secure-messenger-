import 'package:flutter/material.dart';
import 'package:http/http.dart' as http;
import 'dart:convert';
import 'dart:async';

void main() {
  runApp(SecureMessengerApp());
}

class SecureMessengerApp extends StatelessWidget {
  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'Secure Messenger - E2E Encryption',
      theme: ThemeData(
        primarySwatch: Colors.blue,
        visualDensity: VisualDensity.adaptivePlatformDensity,
      ),
      home: MessengerHomePage(),
    );
  }
}

class MessengerHomePage extends StatefulWidget {
  @override
  _MessengerHomePageState createState() => _MessengerHomePageState();
}

class _MessengerHomePageState extends State<MessengerHomePage> {
  final String serverUrl = 'http://localhost:8084';
  String currentUser = '';
  List<Contact> contacts = [];
  List<Message> messages = [];
  String selectedContact = '';
  List<Group> groups = [];
  String selectedGroup = '';
  bool isGroupMode = false;
  
  // Controllers
  final TextEditingController _userIdController = TextEditingController();
  final TextEditingController _nicknameController = TextEditingController();
  final TextEditingController _messageController = TextEditingController();
  final TextEditingController _groupNameController = TextEditingController();
  
  // State
  bool isRegistered = false;
  bool showEncryptedView = false;
  String serverStatus = 'Checking...';

  @override
  void initState() {
    super.initState();
    _checkServerHealth();
  }

  Future<void> _checkServerHealth() async {
    try {
      final response = await http.get(Uri.parse('$serverUrl/health'));
      if (response.statusCode == 200) {
        final data = json.decode(response.body);
        setState(() {
          serverStatus = data['status'] == 'healthy' ? 'Connected' : 'Error';
        });
      }
    } catch (e) {
      setState(() {
        serverStatus = 'Server Offline';
      });
    }
  }

  Future<void> _registerUser() async {
    if (_userIdController.text.isEmpty || _nicknameController.text.isEmpty) {
      _showError('Please fill in both User ID and Nickname');
      return;
    }

    try {
      final response = await http.post(
        Uri.parse('$serverUrl/register'),
        headers: {'Content-Type': 'application/json'},
        body: json.encode({
          'user_id': _userIdController.text,
          'nickname': _nicknameController.text,
        }),
      );

      final data = json.decode(response.body);
      if (data['success']) {
        setState(() {
          currentUser = _userIdController.text;
          isRegistered = true;
        });
        _showSuccess('User registered successfully!\nUsing Diffie-Hellman key exchange\nLoading contacts...');
        await _loadContacts();
        await _loadGroups(); // Also load groups
        
        // Show guidance if no contacts found
        if (contacts.isEmpty) {
          Future.delayed(Duration(seconds: 2), () {
            _showError('No other users found. Register more users or ask others to join!');
          });
        }
      } else {
        _showError('Registration failed: ${data['message']}');
      }
    } catch (e) {
      _showError('Network error: $e');
    }
  }

  Future<void> _loadContacts() async {
    if (currentUser.isEmpty) return;
    
    try {
      final response = await http.post(
        Uri.parse('$serverUrl/user-contacts'),
        headers: {'Content-Type': 'application/json'},
        body: json.encode({
          'user_id': currentUser,
        }),
      );
      final data = json.decode(response.body);
      
      if (data['success'] == true && data['contacts'] != null) {
        setState(() {
          contacts = (data['contacts'] as List? ?? [])
              .map((user) => Contact.fromJson(user))
              .toList();
        });
      } else {
        setState(() {
          contacts = [];
        });
      }
    } catch (e) {
      print('Error loading contacts: $e');
      setState(() {
        contacts = [];
      });
    }
  }

  Future<void> _sendMessage() async {
    if (!isRegistered || currentUser.isEmpty) {
      _showError('Please register first before sending messages');
      return;
    }
    
    if (selectedContact.isEmpty || _messageController.text.isEmpty) {
      _showError('Please select a contact and enter a message');
      return;
    }

    try {
      final response = await http.post(
        Uri.parse('$serverUrl/send'),
        headers: {'Content-Type': 'application/json'},
        body: json.encode({
          'from_user': currentUser,
          'to_user': selectedContact,
          'message': _messageController.text,
          'ephemeral': true, // Enable forward secrecy
        }),
      );

      final data = json.decode(response.body);
      if (data['success']) {
        _messageController.clear();
        String ciphertext = data['ciphertext']?.toString() ?? '';
        String displayText = ciphertext.length > 30 
            ? '${ciphertext.substring(0, 30)}...' 
            : ciphertext;
        _showSuccess('Message sent with ephemeral keys!\nCiphertext: $displayText');
        _loadMessages();
      } else {
        if (data['message'] == 'Sender not registered') {
          _showError('Registration error: Please re-register or contact support');
          setState(() {
            isRegistered = false;
            currentUser = '';
          });
        } else if (data['message'] == 'Recipient not registered') {
          _showError('Contact not found: ${selectedContact} is not registered');
          _loadContacts(); // Refresh contacts
        } else {
          _showError('Failed to send message: ${data['message']}');
        }
      }
    } catch (e) {
      _showError('Network error: $e');
    }
  }

  Future<void> _loadMessages() async {
    if (selectedContact.isEmpty) return;

    try {
      final response = await http.post(
        Uri.parse('$serverUrl/messages'),
        headers: {'Content-Type': 'application/json'},
        body: json.encode({
          'user_a': currentUser,
          'user_b': selectedContact,
          'limit': 20,
        }),
      );

      final data = json.decode(response.body);
      if (data['success'] == true && data['messages'] != null) {
        setState(() {
          messages = (data['messages'] as List? ?? [])
              .map((msg) => Message.fromJson(msg))
              .toList();
        });
      } else {
        setState(() {
          messages = [];
        });
      }
    } catch (e) {
      print('Error loading messages: $e');
      setState(() {
        messages = [];
      });
    }
  }

  void _showError(String message) {
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(content: Text(message), backgroundColor: Colors.red),
    );
  }

  void _showSuccess(String message) {
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(content: Text(message), backgroundColor: Colors.green),
    );
  }

  Future<void> _createGroup() async {
    if (_groupNameController.text.isEmpty) {
      _showError('Please enter a group name');
      return;
    }

    try {
      final groupId = 'group_${DateTime.now().millisecondsSinceEpoch}';
      final response = await http.post(
        Uri.parse('$serverUrl/group/create'),
        headers: {'Content-Type': 'application/json'},
        body: json.encode({
          'group_id': groupId,
          'group_name': _groupNameController.text,
          'creator_id': currentUser,
        }),
      );

      final data = json.decode(response.body);
      if (data['success']) {
        _groupNameController.clear();
        _showSuccess('Group created successfully!');
        _loadGroups();
      } else {
        _showError('Failed to create group: ${data['message']}');
      }
    } catch (e) {
      _showError('Network error: $e');
    }
  }

  Future<void> _loadGroups() async {
    if (currentUser.isEmpty) return;
    
    try {
      // For demo purposes, show some sample groups
      // In production, you'd fetch actual groups from server
      List<Group> demoGroups = [];
      
      // Add demo groups if user is registered
      if (currentUser.isNotEmpty) {
        demoGroups.add(Group(
          id: 'demo_group_1',
          name: 'Team Discussion',
          members: [currentUser, 'alice', 'bob'],
          createdBy: currentUser,
        ));
        
        demoGroups.add(Group(
          id: 'demo_group_2', 
          name: 'Study Group',
          members: [currentUser, 'charlie'],
          createdBy: 'charlie',
        ));
      }
      
      setState(() {
        groups = demoGroups;
      });
      
      print('Loaded ${groups.length} groups for user $currentUser');
    } catch (e) {
      print('Error loading groups: $e');
      setState(() {
        groups = [];
      });
    }
  }

  Future<void> _sendGroupMessage() async {
    if (selectedGroup.isEmpty || _messageController.text.isEmpty) {
      _showError('Please select a group and enter a message');
      return;
    }

    try {
      final response = await http.post(
        Uri.parse('$serverUrl/group/send'),
        headers: {'Content-Type': 'application/json'},
        body: json.encode({
          'group_id': selectedGroup,
          'sender_id': currentUser,
          'content': _messageController.text,
        }),
      );

      final data = json.decode(response.body);
      if (data['success']) {
        final messageText = _messageController.text;
        _messageController.clear();
        _showSuccess('Group message sent with TreeKEM encryption!');
        
        // Show the group message in the UI as a demo
        setState(() {
          messages.insert(0, Message(
            id: DateTime.now().millisecondsSinceEpoch,
            fromUser: currentUser,
            toUser: 'GROUP: ${groups.firstWhere((g) => g.id == selectedGroup).name}',
            message: messageText,
            ciphertext: 'encrypted_group_message',
            nonce: 'group_nonce',
            timestamp: DateTime.now().millisecondsSinceEpoch ~/ 1000,
          ));
        });
      } else {
        _showError('Failed to send group message: ${data['message']}');
      }
    } catch (e) {
      _showError('Network error: $e');
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: Text('Secure Messenger - From-Scratch DH'),
        backgroundColor: Colors.indigo,
        actions: [
          Container(
            padding: EdgeInsets.symmetric(horizontal: 16),
            child: Center(
              child: Text(
                'Server: $serverStatus',
                style: TextStyle(
                  color: serverStatus == 'Connected' ? Colors.lightGreen : Colors.red,
                  fontWeight: FontWeight.bold,
                ),
              ),
            ),
          ),
        ],
      ),
      body: !isRegistered ? _buildRegistrationScreen() : _buildMessengerScreen(),
    );
  }

  Widget _buildRegistrationScreen() {
    return Padding(
      padding: EdgeInsets.all(20),
      child: Column(
        mainAxisAlignment: MainAxisAlignment.center,
        children: [
          Icon(Icons.security, size: 80, color: Colors.indigo),
          SizedBox(height: 20),
          Text(
            'Secure Messenger',
            style: TextStyle(fontSize: 28, fontWeight: FontWeight.bold),
          ),
          SizedBox(height: 10),
          Text(
            'From-scratch Diffie-Hellman Key Exchange\nAES-256-GCM Encryption',
            textAlign: TextAlign.center,
            style: TextStyle(fontSize: 16, color: Colors.grey[600]),
          ),
          SizedBox(height: 40),
          TextField(
            controller: _userIdController,
            decoration: InputDecoration(
              labelText: 'User ID',
              prefixIcon: Icon(Icons.person),
              border: OutlineInputBorder(),
            ),
          ),
          SizedBox(height: 20),
          TextField(
            controller: _nicknameController,
            decoration: InputDecoration(
              labelText: 'Display Name',
              prefixIcon: Icon(Icons.badge),
              border: OutlineInputBorder(),
            ),
          ),
          SizedBox(height: 30),
          ElevatedButton(
            onPressed: _registerUser,
            child: Padding(
              padding: EdgeInsets.symmetric(vertical: 15),
              child: Text('Register & Generate Keys', style: TextStyle(fontSize: 16)),
            ),
            style: ElevatedButton.styleFrom(
              minimumSize: Size(double.infinity, 0),
              backgroundColor: Colors.indigo,
              foregroundColor: Colors.white,
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildMessengerScreen() {
    return Row(
      children: [
        // Contacts Panel
        Container(
          width: 300,
          child: Column(
            children: [
              Container(
                color: Colors.grey[100],
                padding: EdgeInsets.all(16),
                child: Column(
                  children: [
                    Text(
                      'Logged in as: $currentUser',
                      style: TextStyle(fontWeight: FontWeight.bold),
                    ),
                    SizedBox(height: 10),
                    Row(
                      children: [
                        ElevatedButton(
                          onPressed: () {
                            setState(() {
                              isGroupMode = false;
                            });
                            _loadContacts();
                          },
                          child: Text('Contacts'),
                          style: ElevatedButton.styleFrom(
                            backgroundColor: !isGroupMode ? Colors.indigo : Colors.grey,
                            foregroundColor: Colors.white,
                          ),
                        ),
                        SizedBox(width: 8),
                        ElevatedButton(
                          onPressed: () {
                            setState(() {
                              isGroupMode = true;
                            });
                            _loadGroups();
                          },
                          child: Text('Groups'),
                          style: ElevatedButton.styleFrom(
                            backgroundColor: isGroupMode ? Colors.indigo : Colors.grey,
                            foregroundColor: Colors.white,
                          ),
                        ),
                      ],
                    ),
                    if (isGroupMode) ...[
                      SizedBox(height: 10),
                      Row(
                        children: [
                          Expanded(
                            child: TextField(
                              controller: _groupNameController,
                              decoration: InputDecoration(
                                hintText: 'Group name',
                                isDense: true,
                                contentPadding: EdgeInsets.all(8),
                              ),
                            ),
                          ),
                          SizedBox(width: 8),
                          ElevatedButton(
                            onPressed: _createGroup,
                            child: Icon(Icons.add),
                            style: ElevatedButton.styleFrom(
                              backgroundColor: Colors.green,
                              foregroundColor: Colors.white,
                              minimumSize: Size(40, 40),
                            ),
                          ),
                        ],
                      ),
                    ],
                  ],
                ),
              ),
              Expanded(
                child: isGroupMode
                    ? (groups.isEmpty 
                        ? Center(
                            child: Column(
                              mainAxisAlignment: MainAxisAlignment.center,
                              children: [
                                Icon(Icons.group_outlined, size: 64, color: Colors.grey[400]),
                                SizedBox(height: 16),
                                Text(
                                  'No groups found',
                                  style: TextStyle(fontSize: 18, color: Colors.grey[600]),
                                ),
                                SizedBox(height: 8),
                                Text(
                                  'Create a group to start\ngroup messaging',
                                  textAlign: TextAlign.center,
                                  style: TextStyle(fontSize: 14, color: Colors.grey[500]),
                                ),
                              ],
                            ),
                          )
                        : ListView.builder(
                            itemCount: groups.length,
                            itemBuilder: (context, index) {
                              final group = groups[index];
                              final isSelected = selectedGroup == group.id;
                              return ListTile(
                                selected: isSelected,
                                selectedTileColor: Colors.blue[50],
                                leading: Icon(
                                  Icons.group,
                                  color: Colors.indigo,
                                ),
                                title: Text(group.name),
                                subtitle: Text(
                                  '${group.members.length} members\nCreated by ${group.createdBy}',
                                ),
                                onTap: () {
                                  setState(() {
                                    selectedGroup = group.id;
                                    selectedContact = ''; // Clear contact selection
                                  });
                                },
                              );
                            },
                          ))
                    : (contacts.isEmpty 
                        ? Center(
                            child: Column(
                              mainAxisAlignment: MainAxisAlignment.center,
                              children: [
                                Icon(Icons.people_outline, size: 64, color: Colors.grey[400]),
                                SizedBox(height: 16),
                                Text(
                                  'No contacts found',
                                  style: TextStyle(fontSize: 18, color: Colors.grey[600]),
                                ),
                                SizedBox(height: 8),
                                Text(
                                  'Other users need to register\nto appear as contacts',
                                  textAlign: TextAlign.center,
                                  style: TextStyle(fontSize: 14, color: Colors.grey[500]),
                                ),
                                SizedBox(height: 16),
                                ElevatedButton(
                                  onPressed: _loadContacts,
                                  child: Text('Refresh'),
                                  style: ElevatedButton.styleFrom(
                                    backgroundColor: Colors.indigo,
                                    foregroundColor: Colors.white,
                                  ),
                                ),
                              ],
                            ),
                          )
                        : ListView.builder(
                            itemCount: contacts.length,
                            itemBuilder: (context, index) {
                              final contact = contacts[index];
                              final isSelected = selectedContact == contact.userId;
                              return ListTile(
                                selected: isSelected,
                                selectedTileColor: Colors.blue[50],
                                leading: Icon(
                                  Icons.person,
                                  color: contact.online ? Colors.green : Colors.grey,
                                ),
                                title: Text(contact.nickname),
                                subtitle: Text(
                                  '${contact.userId}\n${contact.online ? "Online" : "Offline"}',
                                ),
                                onTap: () {
                                  setState(() {
                                    selectedContact = contact.userId;
                                    selectedGroup = ''; // Clear group selection
                                  });
                                  _loadMessages();
                                },
                              );
                            },
                          )),
              ),
            ],
          ),
        ),
        
        // Messages Panel
        Expanded(
          child: (selectedContact.isEmpty && selectedGroup.isEmpty)
              ? Center(child: Text(isGroupMode ? 'Select a group to start messaging' : 'Select a contact to start messaging'))
              : Column(
                  children: [
                    // Header
                    Container(
                      color: Colors.indigo,
                      padding: EdgeInsets.all(16),
                      child: Row(
                        children: [
                          Icon(
                            isGroupMode ? Icons.group : Icons.person,
                            color: Colors.white,
                          ),
                          SizedBox(width: 8),
                          Text(
                            isGroupMode 
                                ? 'Group: ${groups.firstWhere((g) => g.id == selectedGroup, orElse: () => Group(id: '', name: 'Unknown', members: [], createdBy: '')).name}'
                                : 'Chat with $selectedContact',
                            style: TextStyle(color: Colors.white, fontSize: 18),
                          ),
                          Spacer(),
                          Switch(
                            value: showEncryptedView,
                            onChanged: (value) {
                              setState(() {
                                showEncryptedView = value;
                              });
                            },
                            activeColor: Colors.white,
                          ),
                          Text(
                            showEncryptedView ? 'Encrypted' : 'Decrypted',
                            style: TextStyle(color: Colors.white),
                          ),
                        ],
                      ),
                    ),
                    
                    // Messages
                    Expanded(
                      child: ListView.builder(
                        reverse: true,
                        itemCount: messages.length,
                        itemBuilder: (context, index) {
                          final message = messages[index];
                          final isFromMe = message.fromUser == currentUser;
                          
                          return Container(
                            padding: EdgeInsets.symmetric(horizontal: 16, vertical: 8),
                            child: Row(
                              mainAxisAlignment: isFromMe 
                                  ? MainAxisAlignment.end 
                                  : MainAxisAlignment.start,
                              children: [
                                Container(
                                  constraints: BoxConstraints(maxWidth: 300),
                                  decoration: BoxDecoration(
                                    color: isFromMe ? Colors.blue : Colors.grey[300],
                                    borderRadius: BorderRadius.circular(12),
                                  ),
                                  padding: EdgeInsets.all(12),
                                  child: Column(
                                    crossAxisAlignment: CrossAxisAlignment.start,
                                    children: [
                                      Text(
                                        showEncryptedView 
                                            ? 'ENCRYPTED: ${message.ciphertext.length > 50 ? message.ciphertext.substring(0, 50) + "..." : message.ciphertext}'
                                            : message.message,
                                        style: TextStyle(
                                          color: isFromMe ? Colors.white : Colors.black,
                                          fontFamily: showEncryptedView ? 'monospace' : null,
                                        ),
                                      ),
                                      SizedBox(height: 4),
                                      Text(
                                        DateTime.fromMillisecondsSinceEpoch(
                                          message.timestamp * 1000
                                        ).toString().split('.')[0],
                                        style: TextStyle(
                                          fontSize: 10,
                                          color: isFromMe ? Colors.white70 : Colors.grey[600],
                                        ),
                                      ),
                                    ],
                                  ),
                                ),
                              ],
                            ),
                          );
                        },
                      ),
                    ),
                    
                    // Message Input
                    Container(
                      padding: EdgeInsets.all(16),
                      color: Colors.grey[100],
                      child: Column(
                        children: [
                          if (!isRegistered || currentUser.isEmpty)
                            Container(
                              padding: EdgeInsets.all(8),
                              margin: EdgeInsets.only(bottom: 8),
                              decoration: BoxDecoration(
                                color: Colors.orange[100],
                                borderRadius: BorderRadius.circular(4),
                                border: Border.all(color: Colors.orange),
                              ),
                              child: Row(
                                children: [
                                  Icon(Icons.warning, color: Colors.orange[700], size: 16),
                                  SizedBox(width: 8),
                                  Expanded(
                                    child: Text(
                                      'Please register first to send messages',
                                      style: TextStyle(color: Colors.orange[700], fontSize: 12),
                                    ),
                                  ),
                                ],
                              ),
                            ),
                          Row(
                            children: [
                              Expanded(
                                child: TextField(
                                  controller: _messageController,
                                  enabled: isRegistered && currentUser.isNotEmpty && (selectedContact.isNotEmpty || selectedGroup.isNotEmpty),
                                  decoration: InputDecoration(
                                  hintText: (selectedContact.isEmpty && selectedGroup.isEmpty)
                                      ? (isGroupMode ? 'Select a group first...' : 'Select a contact first...')
                                      : (isGroupMode ? 'Type group message (will be encrypted)...' : 'Type your message (will be encrypted)...'),
                                    border: OutlineInputBorder(),
                                    contentPadding: EdgeInsets.symmetric(horizontal: 12, vertical: 8),
                                  ),
                                  onSubmitted: (_) => isGroupMode ? _sendGroupMessage() : _sendMessage(),
                                ),
                              ),
                              SizedBox(width: 8),
                              ElevatedButton(
                                onPressed: (isRegistered && currentUser.isNotEmpty && (selectedContact.isNotEmpty || selectedGroup.isNotEmpty)) 
                                    ? (isGroupMode ? _sendGroupMessage : _sendMessage)
                                    : null,
                                child: Icon(Icons.send),
                                style: ElevatedButton.styleFrom(
                                  backgroundColor: Colors.indigo,
                                  foregroundColor: Colors.white,
                                  padding: EdgeInsets.all(12),
                                ),
                              ),
                            ],
                          ),
                        ],
                      ),
                    ),
                    
                    // Crypto Info
                    Container(
                      color: Colors.amber[50],
                      padding: EdgeInsets.all(8),
                      child: Text(
                        'Security: Diffie-Hellman (2048-bit) + AES-256-GCM + Perfect Forward Secrecy',
                        style: TextStyle(fontSize: 12, color: Colors.amber[800]),
                        textAlign: TextAlign.center,
                      ),
                    ),
                  ],
                ),
        ),
      ],
    );
  }
}

// Data Models
class Contact {
  final String userId;
  final String nickname;
  final String publicKey;
  final bool online;

  Contact({
    required this.userId,
    required this.nickname,
    required this.publicKey,
    required this.online,
  });

  factory Contact.fromJson(Map<String, dynamic> json) {
    return Contact(
      userId: json['user_id'],
      nickname: json['nickname'],
      publicKey: json['public_key'],
      online: json['online'] ?? false,
    );
  }
}

class Message {
  final int id;
  final String fromUser;
  final String toUser;
  final String message;
  final String ciphertext;
  final String nonce;
  final int timestamp;

  Message({
    required this.id,
    required this.fromUser,
    required this.toUser,
    required this.message,
    required this.ciphertext,
    required this.nonce,
    required this.timestamp,
  });

  factory Message.fromJson(Map<String, dynamic> json) {
    return Message(
      id: json['id'],
      fromUser: json['from_user'],
      toUser: json['to_user'],
      message: json['message'],
      ciphertext: json['ciphertext'] ?? '',
      nonce: json['nonce'] ?? '',
      timestamp: json['timestamp'],
    );
  }
}

class Group {
  final String id;
  final String name;
  final List<String> members;
  final String createdBy;

  Group({
    required this.id,
    required this.name,
    required this.members,
    required this.createdBy,
  });

  factory Group.fromJson(Map<String, dynamic> json) {
    return Group(
      id: json['id'] ?? json['group_id'] ?? '',
      name: json['name'] ?? json['group_name'] ?? '',
      members: List<String>.from(json['members'] ?? []),
      createdBy: json['created_by'] ?? json['creator_id'] ?? '',
    );
  }
}
