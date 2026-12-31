<?php /** @var string $error */ ?>
<h1>Two-factor verification</h1>
<p>Enter the 6-digit code from your authenticator app.</p>
<?php if ($error): ?><p class="err"><?= e($error) ?></p><?php endif; ?>
<form method="post" action="/mfa" novalidate>
  <input type="hidden" name="_csrf" value="<?= e(Session::csrf()) ?>">
  <label>Code
    <input name="code" inputmode="numeric" autocomplete="one-time-code" pattern="\d{6}" required>
  </label>
  <button type="submit">Verify</button>
</form>
<p class="hint">Lost your device? Enter one of your <strong>recovery codes</strong> above instead.</p>
