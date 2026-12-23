const app = require('./app');
mongoose.connect(url).then(() => { app.listen(3000); });
