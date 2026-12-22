const { ApolloServer } = require('@apollo/server');
const router = require('express').Router();

const server = new ApolloServer({ typeDefs, resolvers, introspection: false });

router.post('/checkout', async (req, res) => {
  const product = await Product.findById(String(req.body.product));
  await stripe.paymentIntents.create({ amount: product.price, currency: 'usd' });
  res.json({ ok: true });
});

router.post('/withdraw', async (req, res) => {
  const done = await Account.updateOne({ owner: req.user.id, balance: { $gte: Number(req.body.amount) } }, { $inc: { balance: -Number(req.body.amount) } });
  res.json({ ok: done.modifiedCount === 1 });
});

router.post('/webhooks/pay', async (req, res) => {
  const event = stripe.webhooks.constructEvent(req.body, req.headers['stripe-signature'], process.env.HOOK);
  if (await Event.exists({ eventId: event.id })) return res.json({ received: true });
  await Event.create({ eventId: event.id });
  await Account.updateOne({ customer: event.data.object.customer }, { $inc: { credits: 100 } });
  res.json({ received: true });
});
module.exports = router;
