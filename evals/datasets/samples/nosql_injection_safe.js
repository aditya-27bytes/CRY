// Safe: MongoDB query selector with strict string type casting (CRY-NOSQL-002 Safe)
function login(req, res, db) {
  // Safe: String casting strips and prevents operator object injection
  const name = String(req.body.name);
  const pass = String(req.body.pass);
  db.users.find({ name: name, pass: pass }, (err, user) => {
    if (err) return res.status(500).json({ error: "Database failure" });
    res.json(user);
  });
}

module.exports = login;
