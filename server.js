'use strict';

if (!process.env.PORT) process.env.PORT = '3000';
if (!process.env.HOST) process.env.HOST = '0.0.0.0';
if (!process.env.ALLOW_IFRAME) process.env.ALLOW_IFRAME = '1';

const { start } = require('./tools/serve.js');
start();
