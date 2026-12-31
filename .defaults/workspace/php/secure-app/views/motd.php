<?php /** @var string $motd */ ?>
<h1>Message of the Day (login banner)</h1>
<p><a href="/">&larr; back</a></p>
<p>Shown to everyone on every page. Use it for an authorised-use notice or a maintenance message.
Leave it blank to remove the banner.</p>
<form method="post" action="/motd">
  <input type="hidden" name="_csrf" value="<?= e(Session::csrf()) ?>">
  <label>Banner text
    <input name="motd" value="<?= e($motd) ?>" maxlength="2000">
  </label>
  <button type="submit">Save</button>
</form>
