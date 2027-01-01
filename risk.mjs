// Scam-Call Firewall core: transcript -> risk score + verdict. Pure logic, no I/O.
const RULES = [
 {id:'impersonate-bank', w:30, re:/\b(bank|fraud department|card services)\b/i, label:'Claims to be bank/card services'},
 {id:'impersonate-gov', w:30, re:/\b(irs|social security|police|warrant|arrest)\b/i, label:'Claims government/police authority'},
 {id:'impersonate-delivery', w:20, re:/\b(package|parcel|delivery).{0,40}(held|fee|customs)\b/i, label:'Package-held fee story'},
 {id:'urgency', w:20, re:/\b(immediately|right now|within \d+ (minutes|hours)|account will be (closed|frozen|suspended))\b/i, label:'Manufactured urgency / account threat'},
 {id:'secret-code', w:40, re:/\b(one[- ]time codes?|verification codes?|otp|pin|passwords?)\b|\b(read|tell|give|send|enter)\b[^.!?]{0,20}\bcode\b|\bcode\b[^.!?]{0,30}\b(read|tell|give|send)\b/i, label:'Asks for code/PIN/password'},
 {id:'payment-rail', w:35, re:/\b(gift cards?|bitcoin|crypto|wire transfer|zelle|venmo|cash app|bitcoin atm)\b/i, label:'Pushes gift-card/crypto/wire payment'},
 {id:'safe-account', w:35, re:/\b(move|transfer|send).{0,30}(safe account|new account|protected account)\b|\bwithdraw.{0,20}cash\b.{0,30}\batm\b/i, label:'Move money to a so-called safe account / ATM cash'},
 {id:'remote-access', w:35, re:/\b(anydesk|teamviewer|remote access|install.{0,20}app|screen share)\b/i, label:'Pushes remote-access install'},
 {id:'secrecy', w:25, re:/\b(don'?t tell|keep this (secret|between us)|do not hang up|stay on the line)\b/i, label:'Demands secrecy / staying on line'},
 {id:'callback-refusal', w:25, re:/\b(can'?t call back|no callback|this number only|do not call the number on your card)\b/i, label:'Blocks independent callback'},
 {id:'tech-support', w:30, re:/\b(microsoft|apple|windows) (support|security|technical)\b|\b(computer|device).{0,30}(infected|virus|hacked|compromised)\b/i, label:'Tech-support / infected-device story'},
 {id:'utility-shutoff', w:30, re:/\b(electric|power|gas|water|utility).{0,40}(disconnect|shut ?off|cut off|suspend).{0,30}(today|tonight|within|immediately|hour)/i, label:'Utility shutoff threat with deadline'},
 {id:'family-emergency', w:30, re:/\b(grandma|grandpa|mom|dad|son|daughter).{0,50}(jail|arrested|accident|hospital|bail)\b|\b(bail money|post bail)\b/i, label:'Family-emergency / bail story'},
 {id:'investment-promise', w:30, re:/\b(guaranteed|risk[- ]free).{0,30}(returns?|profit|income)\b|\bdouble your (money|investment)\b|\bcrypto recovery\b.{0,40}\b(fee|pay|deposit)\b/i, label:'Guaranteed-return / crypto-recovery pitch'},
 {id:'toll-fine', w:30, re:/\b(unpaid|outstanding|overdue).{0,30}\b(toll|ticket|fine|dmv)\b|\b(toll|dmv).{0,40}\b(pay|payment|penalty|license).{0,30}\b(today|now|immediately|link)\b/i, label:'Unpaid toll/ticket/DMV fine pressure'},
 {id:'medicare-card', w:30, re:/\b(medicare|medicaid|health insurance).{0,50}(new card|card number|verify|confirm|update).{0,30}(number|details|information)?\b|\b(new medicare card)\b/i, label:'Medicare/health-card verification story'},
 {id:'job-deposit', w:30, re:/\b(job|position|task|training).{0,50}(deposit|equipment fee|pay upfront|starter kit)\b|\b(cash|deposit) (the )?(check|cheque).{0,40}(send|wire|return) (back|the rest)\b/i, label:'Job/task deposit or fake-check story'},
 {id:'charity-pressure', w:30, re:/\b(charity|donation|relief fund|disaster relief).{0,60}(donate|give|pledge).{0,40}(today|now|immediately|gift card|wire|cash)\b|\b(donate|give).{0,30}(gift cards?|wire transfer|crypto)\b.{0,40}(charity|relief|victims)\b/i, label:'Charity/disaster-relief pressure to give now'},
 {id:'advance-fee-loan', w:30, re:/\b(loan|credit line|financing).{0,50}(approved|guaranteed).{0,60}(upfront|advance|processing|insurance) fee\b|\bpay.{0,30}(upfront|advance|processing) fee.{0,50}(loan|release the funds|get approved)\b/i, label:'Advance-fee loan story'},
 {id:'prize-fee', w:30, re:/\b(won|winner|prize|sweepstakes|lottery).{0,60}(fee|tax|pay|deposit|gift card)\b|\b(claim your prize).{0,40}(pay|fee|card)\b/i, label:'Prize/sweepstakes fee-to-claim story'},
 {id:'rental-deposit', w:30, re:/\b(rental|apartment|lease).{0,60}(deposit|first month).{0,50}(wire|zelle|gift card|crypto|before (you )?(see|tour|view))\b|\b(send|wire).{0,30}deposit.{0,40}(hold|secure) (the )?(apartment|rental|unit)\b/i, label:'Rental deposit before viewing story'},
 {id:'refund-overpay', w:30, re:/\b(refund|reimbursement).{0,50}(overpaid|too much|extra|mistake).{0,60}(return|send back|wire|gift card)\b|\b(amazon|subscription).{0,40}refund.{0,50}(gift card|wire|bank details)\b/i, label:'Refund overpayment / return-the-difference story'},
 {id:'debt-collection-threat', w:30, re:/\b(debt collector|collection agency|you owe|outstanding debt).{0,70}(lawsuit|sue|garnish|arrest|jail).{0,50}(today|now|immediately|unless you pay)\b|\bpay.{0,30}(debt|balance).{0,40}(gift card|crypto|wire)\b.{0,30}(today|now)\b/i, label:'Fake debt-collection lawsuit/garnishment threat'},
 {id:'romance-emergency', w:30, re:/\b(my love|darling|sweetheart|fianc[eé]e?)\b.{0,70}(send|wire|transfer).{0,40}(money|crypto|gift cards?|customs|hospital|military|leave)\b|\b(customs|hospital|military).{0,50}(send|wire).{0,40}(money|fee|gift cards?)\b.{0,40}(my love|darling|please trust me)\b/i, label:'Romance / stranded-partner money story'},
 {id:'student-loan-fee', w:30, re:/\b(student loans?|loan forgiveness|forgiveness program)\b.{0,70}(fee|pay|processing|enrollment|gift card|wire)\b|\bpay.{0,30}(processing|enrollment) fee.{0,50}(student loan|forgiveness)\b/i, label:'Student-loan forgiveness fee story'},
 {id:'home-repair-deposit', w:30, re:/\b(roof|driveway|home repair|contractor|solar|pest control)\b.{0,70}\b(deposit|pay upfront|wire|cash today|gift card)\b|\bpay.{0,30}(deposit|upfront).{0,50}(roof|contractor|repair|materials)\b/i, label:'Home-repair contractor deposit story'},
 {id:'pet-recovery-fee', w:30, re:/\b(found your (dog|cat|pet)|lost (dog|cat|pet))\b.{0,70}\b(send|wire|pay|fee|gift card|reward)\b|\b(pet|dog|cat).{0,50}(return|release|vet bill).{0,50}(pay|wire|gift card)\b/i, label:'Lost-pet recovery fee story'},
 {id:'jury-duty-fine', w:30, re:/\b(jury duty|jury summons|missed jury|failure to appear)\b.{0,70}\b(fine|pay|warrant|arrest|gift card|wire|prepaid)\b|\bpay\b.{0,30}\bfine\b.{0,50}\b(jury|court summons)\b/i, label:'Missed-jury-duty fine / warrant story'},
 {id:'vehicle-warranty', w:30, re:/\b(vehicle|car|auto)\b.{0,30}\b(warranty|service contract)\b.{0,60}\b(expir\w*|extend|renew|final notice|pay|press)\b|\bfinal notice\b.{0,50}\b(warranty|service contract)\b/i, label:'Vehicle-warranty expiry robocall story'},
 {id:'virtual-kidnapping', w:35, re:/\b(we have your|i have your|kidnapped|holding your)\b.{0,40}\b(son|daughter|child|husband|wife|mother|father)\b|\b(ransom)\b.{0,50}\b(wire|gift cards?|crypto|bitcoin|cash)\b/i, label:'Virtual-kidnapping / ransom story'},
 {id:'invoice-redirection', w:30, re:/\b(invoice|payment|wire instructions?|bank account|remittance)\b.{0,60}\b(changed|updated|new account|redirect|different account)\b.{0,60}\b(wire|send|pay|transfer)\b|\b(updated|new) (wire|bank|payment) (instructions?|details|account)\b.{0,50}\b(invoice|pay|wire|send)\b/i, label:'Invoice / payment-redirection story'},
 {id:'qr-code-payment', w:30, re:/\b(scan|use) (the |this )?qr code\b.{0,60}\b(pay|payment|fine|fee|parking|toll|deposit)\b|\bqr code\b.{0,50}\b(pay|send money|deposit)\b.{0,40}\b(today|now|immediately)\b/i, label:'QR-code payment / fine story'},
 {id:'ebt-benefit-card', w:30, re:/\b(ebt|snap|food stamp|benefit card)\b.{0,60}\b(card number|pin|verify|confirm|replace|locked|frozen)\b|\b(replace|unlock|verify)\b.{0,40}\b(ebt|snap|benefit) card\b/i, label:'EBT/SNAP benefit-card verification story'},
 {id:'government-grant-fee', w:30, re:/\b(government grant|federal grant|grant money)\b.{0,60}\b(fee|pay|processing|gift card|wire|bank details)\b|\bpay\b.{0,30}\b(processing|release) fee\b.{0,50}\b(grant|federal money)\b/i, label:'Government-grant fee story'},
 {id:'timeshare-resale-fee', w:30, re:/\b(timeshare|vacation ownership)\b.{0,70}\b(buyer|sell|resale|exit)\b.{0,60}\b(fee|upfront|wire|deposit|gift card)\b|\bpay\b.{0,30}\b(upfront|closing) fee\b.{0,50}\b(timeshare|resale)\b/i, label:'Timeshare resale/exit upfront-fee story'},
 {id:'fake-subscription-renewal', w:30, re:/\b(geek squad|norton|mcafee|paypal|amazon prime)\b.{0,60}\b(renewal|renewed|subscription|invoice|charged|auto[- ]?renew)\b.{0,60}\b(call|refund|cancel|dispute)\b|\b(subscription|membership)\b.{0,40}\b(renewed|charged)\b.{0,50}\b(call (us|this number)|refund)\b/i, label:'Fake subscription-renewal invoice / refund call story'},
 {id:'pig-butchering-mentor', w:30, re:/\b(trading mentor|investment group|vip (trading|investment)|signal group)\b.{0,70}\b(deposit|transfer|send|platform|app|withdraw)\b|\b(withdrawal|profit)\b.{0,50}\b(pay|deposit)\b.{0,30}\b(tax|fee|verification)\b.{0,50}\b(release|unlock|withdraw)\b/i, label:'Pig-butchering mentor / withdrawal-tax story'},
 {id:'immigration-bond', w:30, re:/\b(ice|immigration|deportation|visa status)\b.{0,70}\b(pay|bond|fee|gift cards?|wire|arrest|deported)\b|\bpay\b.{0,30}\b(bond|processing fee)\b.{0,50}\b(immigration|deportation|visa)\b/i, label:'Immigration/deportation bond-fee story'},
 {id:'voice-clone-family', w:30, re:/\b(it'?s me|mom|dad|grandma|grandpa)\b.{0,70}\b(send|wire|transfer)\b.{0,40}\b(money|gift cards?|crypto)\b.{0,50}\b(don'?t call|do not call|new number|secret)\b|\b(voice clone|cloned voice|ai voice)\b.{0,50}\b(send|wire|money)\b/i, label:'AI voice-clone family money story'},
 {id:'gold-courier', w:35, re:/\b(buy|purchase|convert).{0,40}\b(gold bars?|gold coins?|cash)\b.{0,70}\b(courier|agent|officer|pick ?up|hand (it )?to|give (it )?to)\b|\b(courier|agent)\b.{0,50}\b(pick ?up|collect)\b.{0,40}\b(gold|cash|card|money)\b/i, label:'Buy gold/cash and hand it to a courier story'},
 {id:'moving-company-hostage', w:30, re:/\b(moving company|movers?|relocation)\b.{0,70}\b(wire|zelle|gift cards?|cash|deposit)\b.{0,50}\b(before|release|deliver|hold)\b|\b(we (have|are holding)|holding) your (furniture|belongings|shipment)\b.{0,60}\b(pay|wire|cash)\b/i, label:'Moving-company deposit / held-belongings story'},
 {id:'funeral-payment', w:30, re:/\b(funeral home|funeral|cremation|burial)\b.{0,70}\b(wire|gift cards?|cash today|pay now|prepaid card)\b|\b(outstanding|unpaid) (funeral|cremation) (bill|balance)\b.{0,50}\b(pay|wire|today)\b/i, label:'Funeral/cremation bill payment-pressure story'},
 {id:'scholarship-fee', w:30, re:/\b(scholarship|college admission|financial aid)\b.{0,70}\b(guaranteed|fee|pay|processing|gift card|wire)\b.{0,40}\b(today|now|secure|claim|release)?\b|\bpay\b.{0,30}\b(processing|application) fee\b.{0,50}\b(scholarship|admission|financial aid)\b/i, label:'Scholarship/admission guaranteed-fee story'},
 {id:'debt-settlement-fee', w:30, re:/\b(debt settlement|debt relief|credit card debt)\b.{0,70}\b(upfront|advance|enrollment|monthly) fee\b|\bpay\b.{0,30}\b(settlement|enrollment) fee\b.{0,50}\b(debt|creditors?)\b/i, label:'Debt-settlement upfront-fee story'},
 {id:'travel-refund-fee', w:30, re:/\b(airline|flight|hotel|travel|booking)\b.{0,60}\b(refund|rebooking|change|voucher)\b.{0,60}\b(fee|pay|gift cards?|wire|card number)\b|\bpay\b.{0,30}\b(refund|rebooking|change) fee\b.{0,50}\b(airline|flight|hotel|booking)\b/i, label:'Fake airline/travel refund or rebooking-fee story'},
 {id:'tax-refund-fee', w:30, re:/\b(tax refund|irs refund|stimulus payment)\b.{0,60}\b(fee|pay|gift cards?|wire|bank details|processing)\b|\bpay\b.{0,30}\b(processing|release) fee\b.{0,50}\b(tax refund|stimulus)\b/i, label:'Tax-refund / stimulus release-fee story'},
 {id:'mystery-shopper-check', w:30, re:/\b(mystery shopper|secret shopper|evaluation task)\b.{0,70}\b(check|cheque|deposit|wire|gift cards?|send back)\b|\b(cash|deposit) (the )?(check|cheque)\b.{0,50}\b(buy|purchase)\b.{0,30}\b(gift cards?|money orders?)\b/i, label:'Mystery-shopper fake-check story'},
 {id:'wallet-seed-phrase', w:40, re:/\b(seed phrase|recovery phrase|private key|secret recovery)\b.{0,60}\b(share|tell|give|enter|read|verify|secure|restore)\b|\b(share|tell|give|enter|read)\b.{0,40}\b(seed phrase|recovery phrase|private key)\b/i, label:'Asks for wallet seed phrase / private key'},
 {id:'social-account-recovery-fee', w:30, re:/\b(instagram|facebook|tiktok|youtube|social media) account\b.{0,60}\b(recover|restore|unlock|reactivate)\b.{0,50}\b(fee|pay|gift cards?|crypto|wire)\b|\bpay\b.{0,30}\b(recovery|unlock) fee\b.{0,50}\b(instagram|facebook|tiktok|account)\b/i, label:'Social-account recovery fee story'},
 {id:'legal-document-service-fee', w:30, re:/\b(legal documents?|court papers?|process server|lawsuit papers?)\b.{0,70}\b(pay|fee|wire|gift cards?|prepaid)\b.{0,50}\b(stop|avoid|prevent|today|now)?\b|\bpay\b.{0,30}\b(service|filing) fee\b.{0,50}\b(legal documents?|court papers?|lawsuit)\b/i, label:'Fake legal-document service / lawsuit fee story'},
 {id:'health-insurance-rebate-fee', w:30, re:/\b(health insurance|insurance rebate|premium rebate|open enrollment)\b.{0,70}\b(fee|pay|gift cards?|wire|bank details)\b.{0,50}\b(claim|release|activate|today|now)?\b|\bpay\b.{0,30}\b(processing|activation) fee\b.{0,50}\b(insurance rebate|premium rebate|health insurance)\b/i, label:'Health-insurance rebate / enrollment fee story'},
 {id:'passport-expedite-fee', w:30, re:/\b(passport|travel document)\b.{0,60}\b(expedite|renewal|processing|release)\b.{0,60}\b(fee|pay|gift cards?|wire|prepaid)\b|\bpay\b.{0,30}\b(expedite|processing) fee\b.{0,50}\b(passport|travel document)\b/i, label:'Passport expedite/renewal fee story'},
 {id:'ticket-resale-deposit', w:30, re:/\b(concert|sports|game|event) tickets?\b.{0,70}\b(deposit|wire|zelle|gift cards?|crypto|pay upfront)\b.{0,50}\b(hold|reserve|transfer|send)?\b|\b(send|wire)\b.{0,30}\bdeposit\b.{0,50}\b(tickets?|seats?)\b/i, label:'Ticket-resale deposit / fake-ticket story'},
 {id:'payroll-direct-deposit-change', w:30, re:/\b(payroll|direct deposit|salary payment)\b.{0,70}\b(change|update|redirect|new bank|different account)\b.{0,60}\b(today|now|immediately|link|form)?\b|\b(update|change)\b.{0,40}\b(direct deposit|payroll)\b.{0,50}\b(bank account|routing|account number)\b/i, label:'Payroll direct-deposit redirection story'},
 {id:'home-title-monitoring-fee', w:30, re:/\b(home title|deed|property title)\b.{0,70}\b(theft|fraud|monitoring|alert|protect)\b.{0,60}\b(fee|pay|gift cards?|wire|prepaid|today|now)\b|\bpay\b.{0,30}\b(monitoring|protection) fee\b.{0,50}\b(home title|deed|property)\b/i, label:'Home-title/deed fraud monitoring-fee story'},
];
function codeAskText(t){
  // Drop pure safety-warning clauses ("we will never ask for your code",
  // "do not share your PIN") so a legitimate fraud alert is not scored as
  // asking for the code. A clause that also says read/tell/give it to me stays.
  return t.split(/(?<=[.!?])\s+/).filter(sent=>{
    const warning=/\b(never|will not|won't|do not|don't|no one)\b[^.!?]{0,40}\b(ask|share|request)\b/i.test(sent)
      && /\b(codes?|pin|passwords?|otp|seed phrase|recovery phrase|private key)\b/i.test(sent);
    const solicits=/\b(read|tell|give|send|enter)\b[^.!?]{0,20}\b(me|us|it|the code)\b/i.test(sent);
    return !(warning && !solicits);
  }).join(' ');
}
export function assess(transcript){
  const t=transcript||'';
  const hits = RULES.flatMap(r=>{
    const m=(r.id==='secret-code'||r.id==='wallet-seed-phrase'?codeAskText(t):t).match(r.re);
    return m?[{...r,evidence:m[0].slice(0,120)}]:[];
  });
  const score = Math.min(100, hits.reduce((s,r)=>s+r.w,0));
  const verdict = score>=60?'HIGH':score>=30?'MEDIUM':'LOW';
  const advice = verdict==='HIGH'
    ? 'Hang up now. Call the official number on your card/statement yourself; never use a number the caller gave.'
    : verdict==='MEDIUM'
    ? 'Do not share codes or pay. End the call and verify via the official number/app before acting.'
    : 'No strong scam signals yet. Still never share one-time codes; verify independently if money is mentioned.';
  return {score, verdict, signals:hits.map(h=>({id:h.id,label:h.label,weight:h.w,evidence:h.evidence})), advice};
}
