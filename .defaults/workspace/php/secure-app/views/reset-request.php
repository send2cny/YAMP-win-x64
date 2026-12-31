<?php /** @var bool $sent */ ?>
<h1>Reset your password</h1>
<?php if ($sent): ?>
  <p>If that account exists, we've sent a reset link (valid 1 hour, single use).
     In this kit the email is written to <code>data/secure-app-outbox/</code>.</p>
  <p><a href="/login">Back to sign in</a></p>
<?php else: ?>
  <form method="post" action="/forgot" novalidate>
    <input type="hidden" name="_csrf" value="<?= e(Session::csrf()) ?>">
    <label>Username
      <input name="username" data-rule="username" required>
    </label>
    <button type="submit">Send reset link</button>
  </form>
<?php endif; ?>
