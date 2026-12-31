<?php /** @var array $errors @var array $old */ ?>
<h1>Create account</h1>
<p><a href="/">&larr; back</a></p>
<form method="post" action="/create" novalidate>
  <input type="hidden" name="_csrf" value="<?= e(Session::csrf()) ?>">
  <label>Username
    <input name="username" data-rule="username" value="<?= e($old['username'] ?? '') ?>" required>
    <?php if (isset($errors['username'])): ?><span class="err"><?= e($errors['username']) ?></span><?php endif; ?>
  </label>
  <label>Email
    <input name="email" data-rule="email" value="<?= e($old['email'] ?? '') ?>" required>
    <?php if (isset($errors['email'])): ?><span class="err"><?= e($errors['email']) ?></span><?php endif; ?>
  </label>
  <label>NRIC/FIN
    <input name="nric" data-rule="nric" value="<?= e($old['nric'] ?? '') ?>" required>
    <?php if (isset($errors['nric'])): ?><span class="err"><?= e($errors['nric']) ?></span><?php endif; ?>
  </label>
  <label>Password
    <input name="password" type="password" data-rule="password" required>
    <?php if (isset($errors['password'])): ?><span class="err"><?= e($errors['password']) ?></span><?php endif; ?>
  </label>
  <label>Role
    <select name="role">
      <option value="user">user</option>
      <option value="admin">admin</option>
      <option value="auditor">auditor</option>
    </select>
  </label>
  <button type="submit">Create</button>
</form>
