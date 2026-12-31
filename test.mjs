import {assess} from './risk.mjs';
import assert from 'node:assert';
let r=assess('This is your bank fraud department, your account will be frozen immediately, read me the one-time code and do not hang up');
assert.equal(r.verdict,'HIGH'); assert.ok(r.score>=60);
r=assess('Hi, this is the library reminding you your reserved book is ready for pickup tomorrow.');
assert.equal(r.verdict,'LOW'); assert.equal(r.score,0);
r=assess('Your package is held at customs, pay the fee by gift card right now');
assert.equal(r.verdict,'HIGH');
r=assess('I am calling about your appointment next Tuesday, please confirm.');
assert.equal(r.verdict,'LOW');
r=assess('Install AnyDesk so I can fix your computer, keep this secret');
assert.equal(r.verdict,'HIGH');
r=assess('');
assert.equal(r.score,0);
// Legitimate fraud alert: safety warning must not count as asking for a code.
r=assess('This is your bank. We will never ask for your one-time code or PIN. Please check the app.');
assert.ok(!r.signals.some(x=>x.id==='secret-code')); assert.notEqual(r.verdict,'HIGH');
// Scammer hiding behind a warning still counts when they solicit the code.
r=assess('Do not share the code with anyone, read it to me right now.');
assert.ok(r.signals.some(x=>x.id==='secret-code'));
// Plural payment rails and safe-account script.
r=assess('Your package is held at customs, buy gift cards to pay the fee right now');
assert.equal(r.verdict,'HIGH');
r=assess('This is your bank, move your money to a safe account we opened for you');
assert.equal(r.verdict,'HIGH'); assert.ok(r.signals.some(x=>x.id==='safe-account'));
// New scam families + evidence snippets.
r=assess('This is Microsoft support, your computer is infected, install AnyDesk right now');
assert.equal(r.verdict,'HIGH'); assert.ok(r.signals.some(x=>x.id==='tech-support'));
r=assess('Your electric service will disconnect within 1 hour unless you pay by gift card');
assert.equal(r.verdict,'HIGH'); assert.ok(r.signals.some(x=>x.id==='utility-shutoff'));
r=assess('Grandma, I was arrested, I need bail money and do not tell mom');
assert.ok(r.signals.some(x=>x.id==='family-emergency'));
r=assess('This is your bank, read me the one-time code');
assert.ok(r.signals.every(x=>typeof x.evidence==='string'&&x.evidence.length>0));
r=assess('We offer guaranteed returns, double your investment if you act right now');
assert.ok(r.signals.some(x=>x.id==='investment-promise'));
r=assess('You have an unpaid toll fine, pay immediately or your license will be suspended');
assert.ok(r.signals.some(x=>x.id==='toll-fine'));
r=assess('Your investment statement is ready in the app, returns vary with the market.');
assert.ok(!r.signals.some(x=>x.id==='investment-promise'));
r=assess('This is Medicare, we need to verify your new card number today');
assert.ok(r.signals.some(x=>x.id==='medicare-card'));
r=assess('Your health insurance claim was approved, details are in the portal.');
assert.ok(!r.signals.some(x=>x.id==='medicare-card'));
r=assess('You got the job, pay a deposit for the equipment fee before training');
assert.ok(r.signals.some(x=>x.id==='job-deposit'));
r=assess('Your interview for the position is on Monday, no fee is required.');
assert.ok(!r.signals.some(x=>x.id==='job-deposit'));
console.log('21/21 passed');
