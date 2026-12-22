module.exports = {
  awsKey: '{{AWS_KEY}}', // expect: secret.key
  database: 'postgres://app:{{PASSWORD}}@db.acme-prod.net/app', // expect: secret.database
};
