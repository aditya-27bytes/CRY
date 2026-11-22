// Vulnerable: MongoDB query selector built directly from unvalidated request properties (CRY-NOSQL-002)
function login(req, res, db) {
  // Vulnerable to operator injection (e.g. { name: "admin", pass: { "$ne": null } })
  db.users.find({ name: req.body.name, pass: req.body.pass }, (err, user) => {
    if (err) return res.status(500).json({ error: "Database failure" });
    res.json(user);
  });
}

module.exports = login;
