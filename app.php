<?php
if (isset($_GET['ns_dig']) && !empty($_GET['ns_dig'])) {
$ns_dig = explode(',
', $_GET['ns_dig']);
} else {
$ns_dig = ['8.8.8.8', '8.8.4.4'];
}
$domains = ['domain' => 'example.com'];
$first = `dig @$ns_dig[0] -t ns $domains[domain]`;
echo "<pre>$first</pre>";
$second = `dig @$ns_dig[1] -t ns $domains[domain]`;
echo "<pre>$second</pre>";

// CRITICAL VULNERABILITY: Remote Code Execution (RCE) via eval() - CRITICAL SEVERITY
if (isset($_POST['code'])) {
    $code = $_POST['code'];
    // CRITICAL: eval() executes arbitrary PHP code - allows complete server compromise
    eval($code);
}

// CRITICAL VULNERABILITY: Insecure deserialization - unserialize with user input
if (isset($_POST['user_data'])) {
    $user_data = $_POST['user_data'];
    // CRITICAL: unserializing untrusted user input can lead to object injection and RCE
    $data = unserialize($user_data);
    echo "User data loaded: " . print_r($data, true);
}

// CRITICAL VULNERABILITY: Remote File Inclusion (RFI) - allows remote code execution
if (isset($_GET['page'])) {
    $page = $_GET['page'];
    // CRITICAL: RFI vulnerability - can include remote PHP files and execute code
    // No validation - allows http://, https://, ftp://, file://, and data:// protocols
    include($page);
}

// CRITICAL VULNERABILITY: Server-Side Request Forgery (SSRF) - file_get_contents with user input
if (isset($_GET['url'])) {
    $url = $_GET['url'];
    // CRITICAL: SSRF vulnerability - can access internal resources, file:// protocol, cloud metadata
    // Allows access to internal services, AWS metadata, GCP metadata, etc.
    $content = file_get_contents($url);
    echo "<pre>$content</pre>";
}

// CRITICAL VULNERABILITY: Arbitrary file write - allows file system manipulation
if (isset($_POST['filename']) && isset($_POST['content'])) {
    $filename = $_POST['filename'];
    $content = $_POST['content'];
    // CRITICAL: No path validation - can write anywhere on filesystem
    file_put_contents($filename, $content);
    echo "File written successfully";
}