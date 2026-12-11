// FIXTURE-RULES: SQL_INJ
// A sort column / direction looked up in a const table of literal SQL words is one of those words (or undefined):
// no request text reaches the statement. A table with a non-literal entry, or a value joined with other text, is not.

const SORT_COLUMNS = new Map([
  ['price', 'unit_price'],
  ['sku', 'sku_code'],
]);
const SORT_DIRECTIONS = Object.freeze({ asc: 'ASC', desc: 'DESC' });
const LOOSE = new Map([['name', process.env.SORT_COL]]);

export function listItems(pool) {
  return async function handler(req, res) {
    const column = SORT_COLUMNS.get(String(req.query.sort));
    const direction = SORT_DIRECTIONS[req.query.dir];
    if (!column || !direction) return res.status(400).end();
    const sql = 'SELECT id FROM items WHERE category = $1 ORDER BY ' + column + ' ' + direction;
    const r = await pool.query(sql, [req.query.category]);
    return res.json(r.rows);
  };
}

export function looseTable(pool) {
  return async function handler(req, res) {
    const col = LOOSE.get(req.query.sort);
    const sql = 'SELECT id FROM items ORDER BY ' + col;
    const r = await pool.query(sql); // EXPECT: SQL_INJ
    return res.json(r.rows);
  };
}

export function joinedText(pool) {
  return async function handler(req, res) {
    const dir = SORT_DIRECTIONS[req.query.dir] + req.query.extra;
    const sql = 'SELECT id FROM items ORDER BY id ' + dir;
    const r = await pool.query(sql); // EXPECT: SQL_INJ
    return res.json(r.rows);
  };
}
