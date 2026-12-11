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

app.get('/products/:slug', async (req, res) => {
  const product = await db.products.findBySlug(req.params.slug);
  res.render('index', {
    title: product.name,
    description: product.summary,
    canonicalUrl: `https://staging.trailhead-outfitters.com/products/${product.slug}`,
  });
});

app.listen(process.env.PORT || 3000);
