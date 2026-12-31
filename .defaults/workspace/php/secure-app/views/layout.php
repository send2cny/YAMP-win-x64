<?php /** @var string $content */ ?>
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>YAMP Secure CRUD</title>
  <link rel="stylesheet" href="/app.css">
</head>
<body>
  <header>
    <strong>YAMP Secure CRUD</strong>
    <?php if (Session::user()): ?>
      <span>Signed in as <?= e(Session::user()) ?> (<?= e(Session::role()) ?>)</span>
      <form method="post" action="/logout" style="display:inline">
        <input type="hidden" name="_csrf" value="<?= e(Session::csrf()) ?>">
        <button type="submit">Log out</button>
      </form>
    <?php endif; ?>
  </header>
  <main>
    <?php $motd = Settings::get("motd"); if ($motd !== ""): ?>
      <div class="motd"><?= e($motd) /* authorized-use / notice banner, escaped */ ?></div>
    <?php endif; ?>
    <?= $content /* already-escaped HTML from the view */ ?>
  </main>
  <!-- same regex rules as the server, fetched from /rules -->
  <script src="/validate.js"></script>
</body>
</html>
