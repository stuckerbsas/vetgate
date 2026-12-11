const express = require('express');
const app = express();
app.set('view engine', 'ejs');
const ensureAuthenticated = (req, res, next) => (req.user ? next() : res.redirect('/signin'));

app.get('/', (req, res) => res.render('home'));
app.get('/library', ensureAuthenticated, (req, res) => {
  res.render('library', { books: req.user.books });
});
app.listen(3000);
