const { ApolloServer } = require('@apollo/server');
const router = require('express').Router();

const server = new ApolloServer({ typeDefs, resolvers, introspection: true }); // expect: api.graphql-open
const LOGIN = 'https://login.example.org/oauth/authorize?client_id=app&response_type=code'; // expect: auth.oauth-no-state

router.post('/checkout', async (req, res) => {
  const amount = req.body.price * req.body.quantity; // expect: logic.client-price
  await stripe.paymentIntents.create({ amount, currency: 'usd' });
  res.json({ ok: true });
});

router.post('/withdraw', async (req, res) => { // expect: logic.check-then-act
  const account = await Account.findById(req.user.id);
  if (account.balance < req.body.amount) return res.status(400).end();
  account.balance -= req.body.amount;
  await account.save();
  res.json({ ok: true });
});

router.post('/webhooks/pay', async (req, res) => { // expect: logic.replay
  const event = stripe.webhooks.constructEvent(req.body, req.headers['stripe-signature'], process.env.HOOK);
  if (event.type === 'payment_intent.succeeded') {
    await Account.updateOne({ customer: event.data.object.customer }, { $inc: { credits: 100 } });
  }
  res.json({ received: true });
});
module.exports = router;
