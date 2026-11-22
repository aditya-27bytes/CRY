// Safe: Same-line sanitizer before database query sink
function getUser(req, res, db) {
  const id = parseInt(req.query.id); db.query(`SELECT * FROM users WHERE id = ${id}`);
}

module.exports = getUser;
