const express = require('express');
const path = require('path');

const app = express();
const SITE = process.env.NODE_ENV === 'production'
  ? 'https://www.trailhead-outfitters.com'
  : 'http://localhost:3000';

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

app.listen(process.env.PORT || 3000);
