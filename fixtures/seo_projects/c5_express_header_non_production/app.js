const express = require('express');
const path = require('path');

const app = express();
const SITE = process.env.SITE_URL || 'https://www.trailhead-outfitters.com';

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
if (process.env.APP_ENV !== 'production') {
  app.use((req, res, next) => {
    res.set('X-Robots-Tag', 'noindex');
    next();
  });
}
app.use(express.static(path.join(__dirname, 'public')));

app.get('/', (req, res) => {
  res.render('index', {
    title: 'Outdoor gear',
    description: 'Tents, packs and boots tested on real trails.',
    canonicalUrl: SITE + '/',
  });
});

app.listen(process.env.PORT || 3000);
