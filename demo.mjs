// Offline demo: node demo.mjs ["caller statement"]
// No argument runs the two scripted examples from the demo video.
import { assess } from './risk.mjs';

const examples = process.argv[2]
  ? [process.argv[2]]
  : [
      'This is your bank fraud department, read me the one-time code ' +
        'immediately or your account will be frozen',
      'Hello, this is the library, your reserved book is ready for pickup',
    ];

for (const text of examples) {
  const r = assess(text);
  console.log(`Caller: "${text}"`);
  console.log(`Verdict: ${r.score}/100 ${r.verdict}`);
  for (const s of r.signals) console.log(`  +${s.weight} ${s.label} — "${s.evidence}"`);
  console.log(`Advice: ${r.advice}\n`);
}
