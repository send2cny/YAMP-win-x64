<?php /** @var array $codes */ ?>
<h1>Your MFA recovery codes</h1>
<p class="err">Save these now - they are shown only once. Each works a single time if you lose your
authenticator. Store them somewhere safe and offline.</p>
<section>
  <ul>
    <?php foreach ($codes as $c): ?><li><code><?= e($c) ?></code></li><?php endforeach; ?>
  </ul>
</section>
<p><a href="/">I've saved them - continue</a></p>
