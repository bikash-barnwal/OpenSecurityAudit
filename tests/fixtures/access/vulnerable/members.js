const router = require('express').Router();

router.post('/members', requireAuth, async (req, res) => {
  const role = req.body.role; // expect: authz.client-role
  await db.query('UPDATE members SET role = $1 WHERE id = $2', [role, req.user.id]);
  res.json({ ok: true });
});
module.exports = router;
