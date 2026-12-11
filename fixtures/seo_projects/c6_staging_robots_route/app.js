const express = require('express');
const path = require('path');

const app = express();
const SITE = process.env.SITE_URL || 'https://www.trailhead-outfitters.com';

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use(express.static(path.join(__dirname, 'public')));

app.get('/', (req, res) => {
  res.render('index', {
    title: 'Outdoor gear',
    description: 'Tents, packs and boots tested on real trails.',
    canonicalUrl: SITE + '/',
  });
});

app.get('/robots.txt', (req, res) => {
  res.type('text/plain');
  if (process.env.APP_ENV === 'staging') {
    return res.send('User-agent: *\nDisallow: /');
  }
  res.send('User-agent: *\nDisallow: /account/\nSitemap: https://www.trailhead-outfitters.com/sitemap.xml');
});

app.listen(process.env.PORT || 3000);
