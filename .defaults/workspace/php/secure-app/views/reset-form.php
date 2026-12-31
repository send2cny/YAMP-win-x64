<?php /** @var string $token @var string $error */ ?>
<h1>Choose a new password</h1>
<?php if ($error): ?><p class="err"><?= e($error) ?></p><?php endif; ?>
<form method="post" action="/reset" novalidate>
  <input type="hidden" name="_csrf" value="<?= e(Session::csrf()) ?>">
  <input type="hidden" name="token" value="<?= e($token) ?>">
  <label>New password
    <input name="password" type="password" data-rule="password" required>
  </label>
  <button type="submit">Set password</button>
</form>
