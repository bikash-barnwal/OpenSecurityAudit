const router = require('express').Router();

router.post('/members', requireAuth, async (req, res) => {
  await db.query('UPDATE members SET name = $1 WHERE id = $2', [req.body.name, req.user.id]);
  res.json({ ok: true });
});
module.exports = router;
