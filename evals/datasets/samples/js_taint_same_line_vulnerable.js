// Vulnerable: Unsanitized request parameter on single line with database query
function getUser(req, res, db) {
  const id = req.query.id; db.query(`SELECT * FROM users WHERE id = ${id}`);
}

module.exports = getUser;
