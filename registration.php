<?php
session_start();

// File path for storing users
$userStorage = __DIR__ . '/users.json';

// Generate CSRF token if missing
if (empty($_SESSION['csrf_key'])) {
    $_SESSION['csrf_key'] = bin2hex(random_bytes(32));
}

$feedback = [
    'errors' => [],
    'success' => ''
];

$inputName = '';
$inputEmail = '';

/* ------------------------------
   Password Strength Validator
--------------------------------*/
function strong_password($pass) {
    return strlen($pass) >= 8
        && preg_match('/[A-Z]/', $pass)
        && preg_match('/[a-z]/', $pass)
        && preg_match('/[0-9]/', $pass)
        && preg_match('/[^A-Za-z0-9]/', $pass);
}

/* ------------------------------
   Load Users from JSON
--------------------------------*/
function fetch_users($file) {
    if (!file_exists($file)) {
        file_put_contents($file, json_encode([]), LOCK_EX);
    }

    $raw = file_get_contents($file);
    $decoded = json_decode($raw, true);

    return is_array($decoded) ? $decoded : [];
}

/* ------------------------------
   Save Users Safely
--------------------------------*/
function write_users($file, $data) {
    $encoded = json_encode($data, JSON_PRETTY_PRINT);

    $temp = $file . '.cache';
    file_put_contents($temp, $encoded, LOCK_EX);
    rename($temp, $file);
}

/* ------------------------------
   Handle Form Submission
--------------------------------*/
if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    // CSRF validation
    if (!isset($_POST['csrf']) || !hash_equals($_SESSION['csrf_key'], $_POST['csrf'])) {
        $feedback['errors']['form'] = 'Security validation failed. Please refresh the page.';
    } else {

        $inputName  = trim($_POST['name'] ?? '');
        $inputEmail = trim($_POST['email'] ?? '');
        $pwd        = $_POST['password'] ?? '';
        $pwd2       = $_POST['confirm_password'] ?? '';

        // Name validation
        if ($inputName === '') {
            $feedback['errors']['name'] = 'Please enter your name.';
        }

        // Email validation
        if ($inputEmail === '' || !filter_var($inputEmail, FILTER_VALIDATE_EMAIL)) {
            $feedback['errors']['email'] = 'Please provide a valid email.';
        }

        // Password validation
        if ($pwd === '') {
            $feedback['errors']['password'] = 'Password cannot be empty.';
        } elseif (!strong_password($pwd)) {
            $feedback['errors']['password'] = 'Password must include uppercase, lowercase, number, and symbol.';
        }

        // Confirm password
        if ($pwd2 === '') {
            $feedback['errors']['confirm'] = 'Please confirm your password.';
        } elseif ($pwd !== $pwd2) {
            $feedback['errors']['confirm'] = 'Passwords do not match.';
        }

        // If no validation errors
        if (empty($feedback['errors'])) {
            try {
                $allUsers = fetch_users($userStorage);

                // Check duplicate email
                foreach ($allUsers as $record) {
                    if (strcasecmp($record['email'], $inputEmail) === 0) {
                        $feedback['errors']['email'] = 'This email is already registered.';
                        break;
                    }
                }

                // Save new user
                if (empty($feedback['errors'])) {
                    $allUsers[] = [
                        'name' => $inputName,
                        'email' => $inputEmail,
                        'password' => password_hash($pwd, PASSWORD_DEFAULT),
                        'registered_at' => date('c')
                    ];

                    write_users($userStorage, $allUsers);

                    $feedback['success'] = 'Registration complete! You may now log in.';
                    $inputName = '';
                    $inputEmail = '';
                    $_SESSION['csrf_key'] = bin2hex(random_bytes(32));
                }

            } catch (Exception $e) {
                $feedback['errors']['form'] = 'Unexpected server issue. Try again later.';
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Register Account</title>
    <link rel="stylesheet" href="assets/style.css">
</head>
<body>
<main class="container">

    <h1>Create an Account</h1>

    <?php if ($feedback['success']): ?>
        <div class="alert success"><?= htmlspecialchars($feedback['success']) ?></div>
    <?php endif; ?>

    <?php if (!empty($feedback['errors']['form'])): ?>
        <div class="alert error"><?= htmlspecialchars($feedback['errors']['form']) ?></div>
    <?php endif; ?>

    <form method="post" class="card" novalidate>
        <input type="hidden" name="csrf" value="<?= htmlspecialchars($_SESSION['csrf_key']) ?>">

        <div class="field">
            <label>Name</label>
            <input type="text" name="name" value="<?= htmlspecialchars($inputName) ?>">
            <?php if (!empty($feedback['errors']['name'])): ?>
                <small class="error"><?= htmlspecialchars($feedback['errors']['name']) ?></small>
            <?php endif; ?>
        </div>

        <div class="field">
            <label>Email</label>
            <input type="email" name="email" value="<?= htmlspecialchars($inputEmail) ?>">
            <?php if (!empty($feedback['errors']['email'])): ?>
                <small class="error"><?= htmlspecialchars($feedback['errors']['email']) ?></small>
            <?php endif; ?>
        </div>

        <div class="field">
            <label>Password</label>
            <input type="password" name="password">
            <?php if (!empty($feedback['errors']['password'])): ?>
                <small class="error"><?= htmlspecialchars($feedback['errors']['password']) ?></small>
            <?php endif; ?>
        </div>

        <div class="field">
            <label>Confirm Password</label>
            <input type="password" name="confirm_password">
            <?php if (!empty($feedback['errors']['confirm'])): ?>
                <small class="error"><?= htmlspecialchars($feedback['errors']['confirm']) ?></small>
            <?php endif; ?>
        </div>

        <button class="btn">Register</button>
    </form>

</main>
</body>
</html>
