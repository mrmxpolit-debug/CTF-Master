require('../shared/ctf-core.js');
require('../shared/ctf-solver.js');
require('../shared/ctf-challenge-solver.js');
var CS = globalThis.CTFChallengeSolver;
console.log('email:', CS.parseQuestion('What is the email?', '', ''));
console.log('How many:', CS.parseQuestion('How many open ports?', '', ''));
console.log('What is the number:', CS.parseQuestion('What is the number?', '', ''));