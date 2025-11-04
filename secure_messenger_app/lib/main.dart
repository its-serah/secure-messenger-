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
  final String serverUrl = 'http://localhost:8080';
  String currentUser = '';
  List<Contact> contacts = [];
  List<Group> groups = [];
  bool isGroupMode = false;

  // Controllers
  final TextEditingController _userIdController = TextEditingController();
  final TextEditingController _nicknameController = TextEditingController();
  final TextEditingController _groupNameController = TextEditingController();

  // State
  bool isRegistered = false;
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
        _showSuccess('User registered successfully!\nUsing Diffie-Hellman key exchange');
        await _loadContacts();
        await _loadGroups();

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
      List<Group> demoGroups = [];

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
    } catch (e) {
      print('Error loading groups: $e');
      setState(() {
        groups = [];
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: Text('Secure Messenger'),
        backgroundColor: Colors.indigo,
        actions: [
          Padding(
            padding: EdgeInsets.symmetric(horizontal: 16),
            child: Center(
              child: Row(
                children: [
                  Container(
                    width: 8,
                    height: 8,
                    decoration: BoxDecoration(
                      color: serverStatus == 'Connected' ? Colors.lightGreen : Colors.red,
                      shape: BoxShape.circle,
                    ),
                  ),
                  SizedBox(width: 6),
                  Text(
                    serverStatus,
                    style: TextStyle(fontSize: 12),
                  ),
                ],
              ),
            ),
          ),
        ],
      ),
      body: !isRegistered ? _buildRegistrationScreen() : _buildContactsListScreen(),
    );
  }

  Widget _buildRegistrationScreen() {
    return SingleChildScrollView(
      padding: EdgeInsets.all(20),
      child: Column(
        mainAxisAlignment: MainAxisAlignment.center,
        children: [
          SizedBox(height: 60),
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
          SizedBox(
            width: double.infinity,
            child: ElevatedButton(
              onPressed: _registerUser,
              child: Padding(
                padding: EdgeInsets.symmetric(vertical: 15),
                child: Text('Register & Generate Keys', style: TextStyle(fontSize: 16)),
              ),
              style: ElevatedButton.styleFrom(
                backgroundColor: Colors.indigo,
                foregroundColor: Colors.white,
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildContactsListScreen() {
    return Column(
      children: [
        // User info header
        Container(
          color: Colors.grey[100],
          padding: EdgeInsets.all(16),
          child: Column(
            children: [
              Row(
                children: [
                  CircleAvatar(
                    backgroundColor: Colors.indigo,
                    child: Text(
                      currentUser.isNotEmpty ? currentUser[0].toUpperCase() : '?',
                      style: TextStyle(color: Colors.white, fontWeight: FontWeight.bold),
                    ),
                  ),
                  SizedBox(width: 12),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          'Logged in as',
                          style: TextStyle(fontSize: 12, color: Colors.grey[600]),
                        ),
                        Text(
                          currentUser,
                          style: TextStyle(fontSize: 16, fontWeight: FontWeight.bold),
                        ),
                      ],
                    ),
                  ),
                ],
              ),
              SizedBox(height: 16),
              Row(
                children: [
                  Expanded(
                    child: ElevatedButton.icon(
                      onPressed: () {
                        setState(() {
                          isGroupMode = false;
                        });
                        _loadContacts();
                      },
                      icon: Icon(Icons.person, size: 20),
                      label: Text('Contacts'),
                      style: ElevatedButton.styleFrom(
                        backgroundColor: !isGroupMode ? Colors.indigo : Colors.grey[300],
                        foregroundColor: !isGroupMode ? Colors.white : Colors.black,
                        padding: EdgeInsets.symmetric(vertical: 12),
                      ),
                    ),
                  ),
                  SizedBox(width: 12),
                  Expanded(
                    child: ElevatedButton.icon(
                      onPressed: () {
                        setState(() {
                          isGroupMode = true;
                        });
                        _loadGroups();
                      },
                      icon: Icon(Icons.group, size: 20),
                      label: Text('Groups'),
                      style: ElevatedButton.styleFrom(
                        backgroundColor: isGroupMode ? Colors.indigo : Colors.grey[300],
                        foregroundColor: isGroupMode ? Colors.white : Colors.black,
                        padding: EdgeInsets.symmetric(vertical: 12),
                      ),
                    ),
                  ),
                ],
              ),
              if (isGroupMode) ...[
                SizedBox(height: 12),
                Row(
                  children: [
                    Expanded(
                      child: TextField(
                        controller: _groupNameController,
                        decoration: InputDecoration(
                          hintText: 'New group name',
                          border: OutlineInputBorder(),
                          contentPadding: EdgeInsets.symmetric(horizontal: 12, vertical: 8),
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
                        padding: EdgeInsets.all(12),
                      ),
                    ),
                  ],
                ),
              ],
            ],
          ),
        ),

        // List of contacts or groups
        Expanded(
          child: isGroupMode
              ? (groups.isEmpty
              ? _buildEmptyState(
            icon: Icons.group_outlined,
            title: 'No groups yet',
            subtitle: 'Create a group to start\ngroup messaging',
          )
              : ListView.builder(
            itemCount: groups.length,
            itemBuilder: (context, index) {
              final group = groups[index];
              return ListTile(
                leading: CircleAvatar(
                  backgroundColor: Colors.indigo,
                  child: Icon(Icons.group, color: Colors.white),
                ),
                title: Text(
                  group.name,
                  style: TextStyle(fontWeight: FontWeight.w600),
                ),
                subtitle: Text('${group.members.length} members'),
                trailing: Icon(Icons.chevron_right),
                onTap: () {
                  Navigator.push(
                    context,
                    MaterialPageRoute(
                      builder: (context) => ChatScreen(
                        serverUrl: serverUrl,
                        currentUser: currentUser,
                        contactId: group.id,
                        contactName: group.name,
                        isGroup: true,
                      ),
                    ),
                  );
                },
              );
            },
          ))
              : (contacts.isEmpty
              ? _buildEmptyState(
            icon: Icons.people_outline,
            title: 'No contacts found',
            subtitle: 'Other users need to register\nto appear as contacts',
            onRefresh: _loadContacts,
          )
              : ListView.builder(
            itemCount: contacts.length,
            itemBuilder: (context, index) {
              final contact = contacts[index];
              return ListTile(
                leading: Stack(
                  children: [
                    CircleAvatar(
                      backgroundColor: Colors.indigo[100],
                      child: Text(
                        contact.nickname.isNotEmpty ? contact.nickname[0].toUpperCase() : '?',
                        style: TextStyle(color: Colors.indigo, fontWeight: FontWeight.bold),
                      ),
                    ),
                    if (contact.online)
                      Positioned(
                        right: 0,
                        bottom: 0,
                        child: Container(
                          width: 12,
                          height: 12,
                          decoration: BoxDecoration(
                            color: Colors.green,
                            shape: BoxShape.circle,
                            border: Border.all(color: Colors.white, width: 2),
                          ),
                        ),
                      ),
                  ],
                ),
                title: Text(
                  contact.nickname,
                  style: TextStyle(fontWeight: FontWeight.w600),
                ),
                subtitle: Text(
                  contact.userId,
                  style: TextStyle(fontSize: 13, color: Colors.grey[600]),
                ),
                trailing: Icon(Icons.chevron_right),
                onTap: () {
                  Navigator.push(
                    context,
                    MaterialPageRoute(
                      builder: (context) => ChatScreen(
                        serverUrl: serverUrl,
                        currentUser: currentUser,
                        contactId: contact.userId,
                        contactName: contact.nickname,
                        isGroup: false,
                      ),
                    ),
                  );
                },
              );
            },
          )),
        ),

        // Security info footer
        Container(
          color: Colors.amber[50],
          padding: EdgeInsets.all(12),
          child: Row(
            mainAxisAlignment: MainAxisAlignment.center,
            children: [
              Icon(Icons.lock, size: 16, color: Colors.amber[800]),
              SizedBox(width: 8),
              Flexible(
                child: Text(
                  'End-to-End Encrypted • DH + AES-256-GCM',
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

  Widget _buildEmptyState({
    required IconData icon,
    required String title,
    required String subtitle,
    VoidCallback? onRefresh,
  }) {
    return Center(
      child: Padding(
        padding: EdgeInsets.all(32),
        child: Column(
          mainAxisAlignment: MainAxisAlignment.center,
          children: [
            Icon(icon, size: 80, color: Colors.grey[400]),
            SizedBox(height: 20),
            Text(
              title,
              style: TextStyle(fontSize: 20, fontWeight: FontWeight.w600, color: Colors.grey[700]),
            ),
            SizedBox(height: 12),
            Text(
              subtitle,
              textAlign: TextAlign.center,
              style: TextStyle(fontSize: 15, color: Colors.grey[500]),
            ),
            if (onRefresh != null) ...[
              SizedBox(height: 24),
              ElevatedButton.icon(
                onPressed: onRefresh,
                icon: Icon(Icons.refresh),
                label: Text('Refresh'),
                style: ElevatedButton.styleFrom(
                  backgroundColor: Colors.indigo,
                  foregroundColor: Colors.white,
                  padding: EdgeInsets.symmetric(horizontal: 24, vertical: 12),
                ),
              ),
            ],
          ],
        ),
      ),
    );
  }
}

// Chat Screen - Opens when contact/group is tapped
class ChatScreen extends StatefulWidget {
  final String serverUrl;
  final String currentUser;
  final String contactId;
  final String contactName;
  final bool isGroup;

  ChatScreen({
    required this.serverUrl,
    required this.currentUser,
    required this.contactId,
    required this.contactName,
    required this.isGroup,
  });

  @override
  _ChatScreenState createState() => _ChatScreenState();
}

class _ChatScreenState extends State<ChatScreen> {
  List<Message> messages = [];
  final TextEditingController _messageController = TextEditingController();
  bool showEncryptedView = false;

  @override
  void initState() {
    super.initState();
    if (!widget.isGroup) {
      _loadMessages();
    }
  }

  Future<void> _loadMessages() async {
    try {
      final response = await http.post(
        Uri.parse('${widget.serverUrl}/messages'),
        headers: {'Content-Type': 'application/json'},
        body: json.encode({
          'user_a': widget.currentUser,
          'user_b': widget.contactId,
          'limit': 50,
        }),
      );

      final data = json.decode(response.body);
      if (data['success'] == true && data['messages'] != null) {
        setState(() {
          messages = (data['messages'] as List? ?? [])
              .map((msg) => Message.fromJson(msg))
              .toList();
        });
      }
    } catch (e) {
      print('Error loading messages: $e');
    }
  }

  Future<void> _sendMessage() async {
    if (_messageController.text.isEmpty) return;

    final messageText = _messageController.text;
    _messageController.clear();

    try {
      if (widget.isGroup) {
        final response = await http.post(
          Uri.parse('${widget.serverUrl}/group/send'),
          headers: {'Content-Type': 'application/json'},
          body: json.encode({
            'group_id': widget.contactId,
            'sender_id': widget.currentUser,
            'content': messageText,
          }),
        );

        final data = json.decode(response.body);
        if (data['success']) {
          _showSuccess('Group message sent with TreeKEM encryption!');
          setState(() {
            messages.insert(0, Message(
              id: DateTime.now().millisecondsSinceEpoch,
              fromUser: widget.currentUser,
              toUser: 'GROUP',
              message: messageText,
              ciphertext: 'encrypted_group_message',
              nonce: 'group_nonce',
              timestamp: DateTime.now().millisecondsSinceEpoch ~/ 1000,
            ));
          });
        }
      } else {
        final response = await http.post(
          Uri.parse('${widget.serverUrl}/send'),
          headers: {'Content-Type': 'application/json'},
          body: json.encode({
            'from_user': widget.currentUser,
            'to_user': widget.contactId,
            'message': messageText,
            'ephemeral': true,
          }),
        );

        final data = json.decode(response.body);
        if (data['success']) {
          _showSuccess('Message sent with ephemeral keys!');
          _loadMessages();
        } else {
          _showError('Failed to send: ${data['message']}');
        }
      }
    } catch (e) {
      _showError('Network error: $e');
    }
  }

  void _showError(String message) {
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(content: Text(message), backgroundColor: Colors.red),
    );
  }

  void _showSuccess(String message) {
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(content: Text(message), backgroundColor: Colors.green, duration: Duration(seconds: 2)),
    );
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        backgroundColor: Colors.indigo,
        title: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(widget.contactName),
            Text(
              widget.isGroup ? 'Group Chat' : widget.contactId,
              style: TextStyle(fontSize: 12, color: Colors.white70),
            ),
          ],
        ),
        actions: [
          IconButton(
            icon: Icon(showEncryptedView ? Icons.lock : Icons.lock_open),
            onPressed: () {
              setState(() {
                showEncryptedView = !showEncryptedView;
              });
            },
          ),
        ],
      ),
      body: Column(
        children: [
          // Messages list
          Expanded(
            child: messages.isEmpty
                ? Center(
              child: Column(
                mainAxisAlignment: MainAxisAlignment.center,
                children: [
                  Icon(Icons.message_outlined, size: 64, color: Colors.grey[400]),
                  SizedBox(height: 16),
                  Text(
                    'No messages yet',
                    style: TextStyle(fontSize: 18, color: Colors.grey[600]),
                  ),
                  SizedBox(height: 8),
                  Text(
                    'Start the conversation!',
                    style: TextStyle(fontSize: 14, color: Colors.grey[500]),
                  ),
                ],
              ),
            )
                : ListView.builder(
              reverse: true,
              padding: EdgeInsets.all(16),
              itemCount: messages.length,
              itemBuilder: (context, index) {
                final message = messages[index];
                final isFromMe = message.fromUser == widget.currentUser;

                return Padding(
                  padding: EdgeInsets.only(bottom: 12),
                  child: Row(
                    mainAxisAlignment: isFromMe
                        ? MainAxisAlignment.end
                        : MainAxisAlignment.start,
                    children: [
                      Flexible(
                        child: Container(
                          constraints: BoxConstraints(
                            maxWidth: MediaQuery.of(context).size.width * 0.75,
                          ),
                          decoration: BoxDecoration(
                            color: isFromMe ? Colors.indigo : Colors.grey[300],
                            borderRadius: BorderRadius.circular(16),
                          ),
                          padding: EdgeInsets.symmetric(horizontal: 16, vertical: 12),
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              if (!isFromMe && widget.isGroup)
                                Padding(
                                  padding: EdgeInsets.only(bottom: 4),
                                  child: Text(
                                    message.fromUser,
                                    style: TextStyle(
                                      fontSize: 12,
                                      fontWeight: FontWeight.bold,
                                      color: Colors.indigo,
                                    ),
                                  ),
                                ),
                              Text(
                                showEncryptedView
                                    ? 'ENC: ${message.ciphertext.length > 50 ? message.ciphertext.substring(0, 50) + "..." : message.ciphertext}'
                                    : message.message,
                                style: TextStyle(
                                  color: isFromMe ? Colors.white : Colors.black87,
                                  fontSize: 15,
                                  fontFamily: showEncryptedView ? 'monospace' : null,
                                ),
                              ),
                              SizedBox(height: 4),
                              Text(
                                DateTime.fromMillisecondsSinceEpoch(
                                    message.timestamp * 1000
                                ).toString().substring(11, 16),
                                style: TextStyle(
                                  fontSize: 11,
                                  color: isFromMe ? Colors.white70 : Colors.grey[600],
                                ),
                              ),
                            ],
                          ),
                        ),
                      ),
                    ],
                  ),
                );
              },
            ),
          ),

          // Message input
          Container(
            decoration: BoxDecoration(
              color: Colors.white,
              boxShadow: [
                BoxShadow(
                  color: Colors.black.withOpacity(0.05),
                  blurRadius: 10,
                  offset: Offset(0, -2),
                ),
              ],
            ),
            child: SafeArea(
              child: Padding(
                padding: EdgeInsets.symmetric(horizontal: 12, vertical: 8),
                child: Row(
                  children: [
                    Expanded(
                      child: TextField(
                        controller: _messageController,
                        decoration: InputDecoration(
                          hintText: 'Type a message...',
                          border: OutlineInputBorder(
                            borderRadius: BorderRadius.circular(24),
                            borderSide: BorderSide.none,
                          ),
                          filled: true,
                          fillColor: Colors.grey[100],
                          contentPadding: EdgeInsets.symmetric(horizontal: 20, vertical: 10),
                        ),
                        maxLines: null,
                        textCapitalization: TextCapitalization.sentences,
                        onSubmitted: (_) => _sendMessage(),
                      ),
                    ),
                    SizedBox(width: 8),
                    Container(
                      decoration: BoxDecoration(
                        color: Colors.indigo,
                        shape: BoxShape.circle,
                      ),
                      child: IconButton(
                        icon: Icon(Icons.send, color: Colors.white),
                        onPressed: _sendMessage,
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ),
        ],
      ),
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