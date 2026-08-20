'use strict';

const express = require('express');
const { evaluate } = require('./policy');

const app = express();
app.use(express.json());

app.post('/release-gate', (req, res) => {
  try {
    const result = evaluate(req.body || {});
    res.status(200).json(result);
  } catch (err) {
    res.status(400).json({ error: 'invalid payload' });
  }
});

app.get('/', (_req, res) => {
  res.status(200).send('release-gate service is up');
});

const PORT = process.env.PORT || 3000;

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`release-gate listening on port ${PORT}`);
  });
}

module.exports = app;
