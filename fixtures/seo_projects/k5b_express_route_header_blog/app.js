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

app.get('/blog/:slug', async (req, res) => {
  const post = await posts.find(req.params.slug);
  res.set('X-Robots-Tag', 'noindex');
  res.render('index', { title: post.title, description: post.summary, canonicalUrl: SITE + req.path });
});

app.listen(process.env.PORT || 3000);
