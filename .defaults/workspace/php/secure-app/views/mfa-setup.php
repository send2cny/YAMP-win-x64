<?php /** @var string $secret @var string $uri @var string $error */ ?>
<h1>Set up two-factor authentication</h1>
<p>Add this secret to an authenticator app (Google Authenticator, Authy, etc.), then enter the code it
shows to confirm.</p>
<?php if ($error): ?><p class="err"><?= e($error) ?></p><?php endif; ?>
<section>
  <p><strong>Secret:</strong> <code><?= e($secret) ?></code></p>
  <p><strong>otpauth URI</strong> (for a QR generator): <code><?= e($uri) ?></code></p>
</section>
<form method="post" action="/mfa/setup" novalidate>
  <input type="hidden" name="_csrf" value="<?= e(Session::csrf()) ?>">
  <label>Code from your app
    <input name="code" inputmode="numeric" pattern="\d{6}" required>
  </label>
  <button type="submit">Enable MFA</button>
</form>
<p><a href="/">Cancel</a></p>
