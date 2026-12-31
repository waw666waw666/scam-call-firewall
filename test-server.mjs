import assert from 'node:assert';
import {voiceTwiml,assessTwiml} from './server.mjs';
assert.match(voiceTwiml(),/Gather input="speech"/);
assert.match(assessTwiml('This is your bank fraud department, read me the one-time code immediately or your account will be frozen'),/high scam risk/);
assert.match(assessTwiml('Hello, this is the library about your reserved book'),/low risk/);
assert.ok(!assessTwiml('<script>alert(1)</script>').includes('<script>'));
console.log('server tests 4/4 passed');
