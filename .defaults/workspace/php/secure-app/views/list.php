<?php /** @var ?array $me @var string $role @var array $accounts @var ?array $audit @var ?array $pii */ ?>
<h1>Dashboard</h1>

<section>
  <h2>Your record</h2>
  <?php if ($me): ?>
    <p><?= e($me['username']) ?> &middot; <?= e($me['role']) ?> &middot; <?= e($me['email'] ?? '') ?>
       &middot; email <?= ($me['verified'] ?? false) ? 'verified' : 'unverified' ?></p>
    <p><strong>Two-factor:</strong>
      <?php if ($me['mfa'] ?? false): ?>
        on &middot; <?= (int)($me['recovery'] ?? 0) ?> recovery codes left
        <form method="post" action="/mfa/codes" style="display:inline">
          <input type="hidden" name="_csrf" value="<?= e(Session::csrf()) ?>">
          <button>Regenerate codes</button>
        </form>
        <form method="post" action="/mfa/disable" style="display:inline">
          <input type="hidden" name="_csrf" value="<?= e(Session::csrf()) ?>">
          <button>Disable</button>
        </form>
      <?php else: ?>
        off &middot; <a href="/mfa/setup">Set up MFA</a>
      <?php endif; ?>
    </p>
  <?php endif; ?>
</section>

<?php if (Rbac::can($role, "account.create")): ?>
  <p><a href="/create">+ Create account</a><?php if (Rbac::can($role, "motd.set")): ?>
     &middot; <a href="/motd">Set login banner (MOTD)</a><?php endif; ?></p>
<?php endif; ?>

<?php if ($accounts): ?>
<section>
  <h2>Accounts <small>(no PII shown here - the admin DB account cannot even read it)</small></h2>
  <table>
    <tr><th>ID</th><th>Username</th><th>Role</th><th>Created</th><th></th></tr>
    <?php foreach ($accounts as $a): ?>
      <tr>
        <td><?= e($a['id']) ?></td><td><?= e($a['username']) ?></td>
        <td><?= e($a['role']) ?></td><td><?= e($a['created_at']) ?></td>
        <td>
          <?php if (Rbac::can($role, "role.change")): ?>
          <form method="post" action="/role" style="display:inline">
            <input type="hidden" name="_csrf" value="<?= e(Session::csrf()) ?>">
            <input type="hidden" name="id" value="<?= e($a['id']) ?>">
            <select name="role">
              <option value="user">user</option><option value="admin">admin</option><option value="auditor">auditor</option>
            </select>
            <button>Set role</button>
          </form>
          <?php endif; ?>
          <?php if (Rbac::can($role, "pii.read")): ?>
          <form method="post" action="/pii" style="display:inline">
            <input type="hidden" name="_csrf" value="<?= e(Session::csrf()) ?>">
            <input type="hidden" name="id" value="<?= e($a['id']) ?>">
            <button>Review PII</button>
          </form>
          <?php endif; ?>
        </td>
      </tr>
    <?php endforeach; ?>
  </table>
</section>
<?php endif; ?>

<?php if ($pii): ?>
<section class="pii">
  <h2>PII review (auditor) <small>- decrypted with the private key; this view was itself audited</small></h2>
  <p><?= e($pii['username'] ?? '') ?> &middot; email <?= e($pii['email'] ?? '') ?> &middot; NRIC <?= e($pii['nric'] ?? '') ?></p>
</section>
<?php endif; ?>

<?php if ($audit !== null): ?>
<section>
  <h2>Audit trail <small>(append-only; no account may alter it)</small></h2>
  <table>
    <tr><th>When</th><th>Actor</th><th>Action</th><th>Target</th><th>IP</th><th>Detail</th></tr>
    <?php foreach ($audit as $r): ?>
      <tr><td><?= e($r['at']) ?></td><td><?= e($r['actor']) ?></td><td><?= e($r['action']) ?></td>
          <td><?= e($r['target']) ?></td><td><?= e($r['client_ip']) ?></td><td><?= e($r['detail']) ?></td></tr>
    <?php endforeach; ?>
  </table>
</section>
<?php endif; ?>
