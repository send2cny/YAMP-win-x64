<?php /** @var string $error */ ?>
<h1>Sign in</h1>
<?php if ($error): ?><p class="err"><?= e($error) ?></p><?php endif; ?>
<form method="post" action="/login" novalidate>
  <input type="hidden" name="_csrf" value="<?= e(Session::csrf()) ?>">
  <label>Username
    <input name="username" data-rule="username" autocomplete="username" required>
  </label>
  <label>Password
    <input name="password" type="password" autocomplete="current-password" required>
  </label>
  <button type="submit">Sign in</button>
</form>
<p><a href="/register">Create an account</a> &middot; <a href="/forgot">Forgot password?</a></p>
<p class="hint">Seeded accounts (see README): <code>admin1</code>, <code>user1</code>, <code>auditor1</code>.</p>
