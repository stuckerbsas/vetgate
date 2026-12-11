const express = require('express');
const app = express();

app.use((req, res, next) => {
  res.setHeader('X-Robots-Tag', 'noindex');
  next();
});

app.get('/api/orders', (req, res) => res.json([]));
app.get('/robots.txt', (req, res) => res.type('text/plain').send('User-agent: *\nDisallow: /'));

app.listen(8080);
