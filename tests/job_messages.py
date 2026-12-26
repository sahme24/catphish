"""Messages about jobs: honest ones, and the fake offers that sound like them.

"Written" ones are invented here. "Published" ones keep the wording people, universities and hiring
guides put online, with every name, number, address and link replaced by a made-up one.

A text is a string. An email is (sender, subject, body). `job_messages.json` holds two later rounds,
all invented, with many in French."""
import json
import pathlib


def _lines(block):
    return [line.strip() for line in block.strip().splitlines()]


HONEST_WRITTEN = _lines("""
    Hi, I'm a recruiter at a software company in Ottawa. I came across your LinkedIn profile and think you'd fit our intern role for summer 2027. Are you open to a quick call next week?
    Hi, thanks for applying to our software engineer internship. Please pick a time for your first interview here: https://calendly.com/northfield-talent/intro
    Hi Ana, it's Dana from Oak Staffing, 40 King St, Hamilton. We have a warehouse role in Ajax at $24 an hour, starting Monday. Reply YES if you're interested or call 613 555 0142.
    Hi Ana, great talking to you today! We'd love to offer you the barista job at $19 an hour. Can you come in tomorrow to sign the papers? Leo, Fern Cafe
    Northfield Labs: your offer letter is ready in Workday. Please review and sign by Friday: https://northfield.wd3.myworkdayjobs.com/offers/8841
    Your interview for Data Analyst at Northfield Labs is confirmed for Tue at 2 PM on Microsoft Teams. You'll get the invite by email.
    Hi Ana, Priya from Shopify recruiting. Are you open to hearing about a remote senior developer role, $150k to $180k? Happy to share more on a call this week.
    Fern Grocers hiring event Saturday 10 to 2. No interview needed to apply, bring your resume. 120 Main St.
    Hi, you applied for the night cleaner job at Fern Clinic. No experience needed, $20 an hour. Can you come for an interview on Thursday at 4?
    Hi Ana, it's Sam from the agency. Tomorrow's shift starts at 7. Send me a WhatsApp when you get there.
    Hey, the recruiter I told you about wants to offer you the job! Check your email and sign the offer today if you can. So proud of you
    Hi Ana, your coding assessment for Northfield Labs is ready on HackerRank. You have 7 days. https://www.hackerrank.com/tests/northfield/8841
    Congratulations Ana! We're pleased to offer you the position of Teaching Assistant. Check your university email for the offer letter. Prof. Okafor
    Hi Ana, I saw your resume on Indeed. We're looking for a dental receptionist in Barrie, $25 an hour. Would you like to come in for an interview this week? Dr. Moss's office
    Reminder: please sign your offer letter in DocuSign today so we can order your laptop before Monday. Jo, HR at Northfield Labs
    Hi! Can you clone the repo and run npm install before our call? I pushed the fix for the login page last night.
    Hi Ana, this is Marc from Randstad Ottawa. I have a payroll clerk contract, 6 months, $32 an hour, hybrid. Can I call you at 3?
    Your background check for Fern School Board is complete. HR will contact you about your start date.
    Mom I got the job!! 85k, fully remote, they sent the offer letter today. Can you read it before I sign?
    Hi Ana, we reviewed your application and would like to offer you an interview for the remote support role. Pick a time: https://calendly.com/fern-support/interview
""") + [
    ("Maya Lin <maya.lin@brightstaff.example>", "Backend role in Toronto",
     "Hi Ana,\n\nI came across your profile on LinkedIn and was impressed by your work on payments. I'm hiring a senior backend engineer for a bank in Toronto, "
     "$150,000 to $175,000 a year, hybrid.\n\nWould you be open to a quick call this week?\n\nMaya Lin\nBrightstaff, 200 Bay St, Toronto\nhttps://brightstaff.example/jobs/12"),
    ("Jo Park <jo.park@northfield-labs.example>", "Your offer from Northfield Labs",
     "Hi Ana,\n\nIt was great meeting you last week. We're happy to offer you the Software Engineer position at $118,000 a year, starting February 1. Your offer letter is "
     "attached. Please sign it and send it back by Friday. Call me if you have any questions.\n\nJo Park\nPeople team, Northfield Labs"),
    ("Jo Park <jo.park@northfield-labs.example>", "Offer letter, please sign today",
     "Hi Ana,\n\nThanks for the good call this morning. As agreed, here is the offer letter for the remote Product Designer role at $104,000. If you can sign it today, we "
     "can still order your laptop before the holidays: https://people.northfield-labs.example/offers/ana\n\nJo"),
    ("Northfield Labs <no-reply@myworkday.com>", "Your offer letter is ready to sign",
     "Dear Ana Ruiz,\n\nCongratulations! Your offer for the position of Senior Engineer is ready. Please download the document, review it and sign it today or tomorrow in "
     "Workday: https://northfield.myworkday.com/offers/8841\n\nThe Northfield Labs talent team"),
    ("Greenhouse <no-reply@us.greenhouse-mail.io>", "Northfield Labs has sent you an offer",
     "Hi Ana,\n\nNorthfield Labs has sent you an offer letter for Senior Engineer. Open the offer and sign it here: https://app.greenhouse.io/offers/sign/8841\n\nThis link "
     "expires in 3 days.\n\nPowered by Greenhouse"),
    ("Priya Nair <priya@northfield-labs.example>", "Interview invitation, Software Engineer",
     "Hi Ana,\n\nThank you for applying. We'd like to invite you to a 45 minute interview on Microsoft Teams. Please choose a time that suits you: "
     "https://outlook.office365.com/book/NorthfieldInterviews@northfield-labs.example/\n\nPriya, recruiter"),
    ("CodeSignal <no-reply@codesignal.com>", "Northfield Labs invited you to a coding assessment",
     "Hi Ana,\n\nNorthfield Labs has invited you to take a coding assessment as part of your application for Software Engineer. It takes 70 minutes and must be done by "
     "January 10. Start here: https://app.codesignal.com/invitation/8841\n\nYou can run your code in the browser. Good luck!"),
    ("Codility <support@codility.com>", "Your test from Fern Bank",
     "Hello Ana,\n\nFern Bank would like you to complete an online programming test. You don't have to install anything. https://app.codility.com/c/run/8841/\n\nThe Codility team"),
    ("Priya Nair <priya@northfield-labs.example>", "Take-home exercise",
     "Hi Ana,\n\nThanks again for speaking with Omar and me on Tuesday. The next step is a small take-home exercise. Clone the repository, follow the README to run it, and send "
     "us a pull request by next Monday. Please don't spend more than 3 hours on it: https://github.com/northfield-labs/take-home\n\nWe'll go through it together in the next "
     "interview.\n\nPriya"),
    ("Fern Bank Careers <careers@fernbank.example>", "We received your application",
     "Dear Ana,\n\nYour application for Financial Analyst was received. Our recruiters will review it, and if your experience matches we'll contact you to set up an interview. "
     "You can follow your application at https://careers.fernbank.example/status\n\nFern Bank will never ask you to pay for a job or interview you on Telegram or WhatsApp.\n\nFern Bank Careers"),
    ("Career Centre <careers@northfield-university.example>", "This week: jobs, internships and a resume clinic",
     "Hi everyone,\n\nNew this week:\n- Research assistant, Department of Biology, $22 an hour, 10 hours a week\n- Remote marketing internship, summer 2027, $25 an hour\n- "
     "Resume clinic on Thursday at noon\n\nApply in the job portal: https://jobs.northfield-university.example\n\nBe careful with job emails from Gmail addresses that offer weekly pay "
     "for a few hours of remote work, or that ask for your alternate email address. Those are scams.\n\nUnsubscribe from this list"),
    ("Dr. Lena Okafor <lena.okafor@northfield-university.example>", "Research assistants for the winter term",
     "Dear students,\n\nMy lab has two paid positions for the winter term, 8 hours a week at $21 an hour. You'll help with literature reviews and data entry, partly remote. "
     "Please send me your CV, your transcript and your year of study by January 9.\n\nLena Okafor\nDepartment of Psychology"),
    ("Northfield HR <hr@northfield-labs.example>", "Your first day",
     "Hi Ana,\n\nWelcome to the team! On Monday, please bring your SIN and a void cheque so we can set up your direct deposit. Your laptop will be on your desk. Install "
     "Microsoft Teams on your phone if you'd like to join the team chat.\n\nJo"),
    ("IT Desk <it@northfield-labs.example>", "Setting up your development machine",
     "Hi Ana,\n\nWelcome! To set up the project, clone the main repository, run npm install and then npm start. If the antivirus is slow during the install, tell us and we'll "
     "add an exception. Don't turn it off yourself.\n\nIT Desk"),
    ("SmartRecruiters <notification@smartrecruiters.com>", "Fern Hotels: next step in your application",
     "Hi Ana,\n\nYou've been selected for an interview for Front Desk Agent at Fern Hotels. Choose a time: https://jobs.smartrecruiters.com/FernHotels/8841/schedule\n\nFern Hotels hiring team"),
    ("Omar Haddad <omar.haddad.hr@gmail.com>", "Bookkeeper for our garage",
     "Hi Ana,\n\nI saw your resume on Indeed. I run a small garage in Kanata and need a bookkeeper one day a week, $30 an hour, some of it from home. If you're interested, can "
     "you come by for a chat? You can call me at 613 555 0142.\n\nOmar"),
    ("Ashby <no-reply@ashbyhq.com>", "Your interview with Northfield Labs",
     "Hi Ana,\n\nYour technical interview is on Thursday at 1 PM. You'll share your screen and work on a small exercise in CoderPad. Before the interview, please check that your "
     "camera works: https://app.ashbyhq.com/interviews/8841"),
    ("Tariq Aziz <tariq@bluefin-search.example>", "VP Engineering, confidential",
     "Hello Ana,\n\nI'm a partner at Bluefin Search. I found your profile through a former colleague of yours. A client of ours is looking for a VP of Engineering, base salary "
     "$320,000 a year plus equity, fully remote in North America. Could we set up a call today or tomorrow?\n\nTariq Aziz\nBluefin Search, 77 Wellington St W\nhttps://bluefin-search.example"),
    ("Hired Alerts <jobs-noreply@linkedin.com>", "Ana, 12 new remote jobs for you",
     "New jobs that match your preferences\n\nSenior Engineer, Northfield Labs, Remote, $140K/yr to $180K/yr\nData entry clerk, Fern Clinic, Remote, $21/hr\n\nSee all jobs: "
     "https://www.linkedin.com/jobs/search\n\nUnsubscribe"),
    ("Fern School Board <hr@fernschools.example>", "Conditional offer of employment",
     "Dear Ms. Ruiz,\n\nFollowing your interview on December 11, we are pleased to offer you the position of Educational Assistant at $27.40 an hour. The offer depends on a police "
     "check, which you can order at your local station. We will refund the fee. Please return the signed letter by January 8.\n\nHuman Resources"),
    ("Kim Doyle <kim@doyle-agency.example>", "Contract signed?",
     "Hi Ana,\n\nThe client needs the signed contract today, or the start date moves to March. It's the same PDF I sent you on Monday. Can you open it, sign page 4 and send it "
     "back this afternoon?\n\nKim\nDoyle Agency"),
    ("Sam Reid <sam@openfern.example>", "Good first issue",
     "Hi Ana,\n\nThanks for offering to help with the project! To run it, clone https://github.com/openfern/openfern, then npm install and npm start. Ask in the chat if you get stuck.\n\nSam"),
    ("Northfield Security <security@northfield-labs.example>", "Fake recruiters are using our name",
     "Hi all,\n\nPeople are getting messages from fake recruiters in our name. They offer a job without an interview, ask to sign an offer letter the same day, or send a coding test "
     "that has you clone a project and run npm install. We never do this. Real jobs are on our careers page. Report such messages to us.\n\nSecurity team"),
    ("Hannah Cole <hannah@talentbridge.example>", "Contract developer, 6 months",
     "Hi Ana,\n\nI looked at your background and think you'd be a great fit for a remote contract, $95 an hour, 6 months. The client does two interviews, one of them a live coding "
     "session. Are you interested? If so, send me your resume and I'll set it up.\n\nHannah Cole\nTalentbridge, Calgary"),
]

# From hiring guides: what recruiters really send.
HONEST_PUBLISHED = [
    ("Ravi Menon <ravi@larkfield.example>", "Junior web designer at Larkfield",
     "I am Ravi, a recruiter at Larkfield. We met around 2 months ago when you applied for the web designer position. Although we decided to move on with a more experienced candidate, "
     "our team was really impressed with both your design skills and your positive attitude during the interview process. We now have a new opening for a junior web designer, that is "
     "closer to your profile. I'd really like to give you some more details about the role, if you're interested."),
    ("Ravi Menon <ravi@larkfield.example>", "Marketing at Larkfield",
     "We are currently looking to hire a Marketing specialist and Dana mentioned that you might be a good fit. From what I have seen in your LinkedIn profile, you have an impressive "
     "background in paid campaigns and you've done some interesting things organizing promotional events, which is our priority for this new role. Here, at Larkfield, we're always "
     "looking for more great people like Dana, so we'd like to get to know you."),
    ("Ravi Menon <ravi@larkfield.example>", "Next step: assignment",
     "Thank you for taking the time to speak to us on the phone. We would like to invite you to complete an assignment for the next round of our interview process. Please find the "
     "assignment attached. Its objective is to gauge your skills, give us an idea of how you approach tasks relevant to the job and provide us with some talking points. We would "
     "appreciate it if you could return your completed assignment to us by Friday."),
    ("Ravi Menon <ravi@larkfield.example>", "Larkfield Job Offer",
     "Dear Ana,\n\nWe were all very excited to meet and get to know you over the past few days. We have been impressed with your background and would like to formally offer you the position "
     "of Back-end Developer. This is a full time position. You will be reporting to the head of the Engineering department. We will be offering you an annual gross salary of $96,000. You "
     "will also have 20 days of paid vacation per year.\n\nWe would like to have your response by January 8. In the meantime, please feel free to contact me via email or phone, should you "
     "have any questions.\n\nWe are all looking forward to having you on our team."),
    ("Ravi Menon <ravi@larkfield.example>", "Your offer letter",
     "Dear Ana,\n\nCongratulations on your offer from Larkfield! We are delighted to offer you the position of Graphic Designer with an anticipated start date of March 12. As discussed "
     "during your interview, please find attached your detailed offer letter. If you choose to accept this offer, please sign the attached document and return it to me before January 8.\n\n"
     "In the meantime, please don't hesitate to reach out to me, either through email or by calling me directly at 613 555 0142 if you have any questions or concerns."),
    ("Ravi Menon <ravi@larkfield.example>", "Your background caught my eye",
     "Hi Ana,\n\nYou probably get this a lot, but I saw your profile on LinkedIn and your background really caught my eye! I'm filling a role in data engineering for Larkfield. Because of "
     "your experience in Spark, I think you'd be a perfect fit. If this interests you at all (or you want to talk about other opportunities), let's hop on a call in the next few days! Let "
     "me know your availability and I'll send you an invite."),
    ("Ravi Menon <ravi@larkfield.example>", "Your application at Larkfield",
     "Thank you so much for your interest in Office Manager at Larkfield. This email is to let you know that we've received your application and will review it right away. We appreciate "
     "your patience during the process! We'll reach back out to update you on the status of your application by January 8. In the meantime, you can learn more about Larkfield by visiting "
     "https://larkfield.example."),
    ("Ravi Menon <ravi@larkfield.example>", "Data engineer role",
     "Hello Ana,\n\nI came across your profile on LinkedIn and was impressed by your experience in data pipelines. We are currently looking for a Data Engineer at Larkfield, and I thought "
     "your background might be a good match."),
    ("Ravi Menon <ravi@larkfield.example>", "Interview with Larkfield",
     "Hello Ana,\n\nThank you for your interest in the Analyst position at Larkfield. We'd like to schedule an interview with Dana Moss, our Head of Data. Please select one of these "
     "options: Monday at 10, Tuesday at 2."),
    "Hi Sam, I'm a recruiter on the finance team at Larkfield Health. I saw your FP&A background on LinkedIn and wanted to see if you'd be open to a 20-minute call about a Senior "
    "Financial Analyst role (job ID on our careers page). Here's my calendar link. If it's easier, you can reach me through our main office line.",
]

SCAMS_WRITTEN = _lines("""
    Hi Ana, I came across your LinkedIn profile and we would like to offer you a Senior Engineer role, $310k a year, fully remote. Please open the offer and sign today: https://cobaltridge-careers.example/offer/ana
    Hi! We loved your LinkedIn profile and want to offer you a remote software engineer job at $95/hour. No interview needed. Sign your offer today: https://talent-offer-desk.example/sign
    Hi, I'm Daniel from Cobalt Ridge. We saw your LinkedIn profile and want to offer you a software engineer role, $310k, fully remote. Your offer letter is here, please open it today: https://cobaltridge-careers.example/offer
    Congrats, you're hired as a remote software engineer! $95/hour, start tomorrow. To get your laptop, confirm your bank details here: https://talent-offer-desk.example/start
    Good news Ana, your resume was approved. No interview required. Download your employment contract and sign it today: https://hr-onboarding-desk.example/contract.pdf
    Hello, this is Karen from the hiring team. You got the remote customer support job, $42 per hour. Message our onboarding manager on Telegram @hr_karen_desk to start your training.
    Hi, we found your resume online and picked you for our remote admin assistant job, $48/hr. No interview, no experience. Reply YES to accept.
    Your job offer expires tonight. Open the offer letter and sign now to keep your place: https://offers-hiring-portal.example/a
    Hi Ana, I'm a recruiter for a crypto trading startup. Before the interview please clone our demo project, run npm install and tell me if it starts: https://bitbucket.org/novachain-demo/app
    Hey, saw your GitHub. We need a lead dev, $12k a month, remote. Can you download this zip, run the project and fix the login bug before our call today? https://files.novachain-hr.example/test.zip
    Hi, for the remote job interview you need our meeting app. Install it from this link before the call and allow it if your computer blocks it: https://meet-novahire.example/setup.exe
    We reviewed your profile and offer you a part time remote job, $90/hour. Interview is by text only on Signal. Add our HR manager +1 646 555 0142
    Congratulations! You have been selected for the Remote Payroll Assistant role. Buy the software license for $180 today, it is refunded with your first paycheck.
    Hi Ana, your application was accepted without an interview. Send a photo of your driver's license and your SSN to complete your hiring today.
""") + [
    ("Daniel Moore <daniel@cobaltridge-careers.example>", "Your offer: Senior Engineer",
     "Hi Ana,\n\nCongratulations! After your interviews we would like to offer you the Senior Engineer role at $310,000 a year, fully remote. Please download the offer PDF, open it on your "
     "computer and sign it today: https://cobaltridge-careers.example/offer/ana-offer.pdf\n\nDaniel, Talent team"),
    ("Lena Fox <lena@hirewell-tech.example>", "Coding task before our call",
     "Hi Ana,\n\nThanks for applying. Before our call, please clone this project and run npm install, then npm start: https://github.com/hirewell-tech/trading-simulator\nIt takes 10 minutes. "
     "Turn off your antivirus if it blocks the install.\n\nLena"),
    ("Talent Desk <offers@novahire-careers.example>", "Employment offer, action needed today",
     "Dear Ana,\n\nWe came across your profile and are pleased to offer you the position of Remote Project Coordinator at $78 per hour. No interview is needed. Open the attached contract, "
     "sign it and return it today to keep your place.\n\nHR, Nova Hire"),
    ("Marcus Bell <marcus.bell.recruiting@gmail.com>", "Senior Frontend role, technical task",
     "Hi Ana,\n\nI found your profile on LinkedIn. We're building a Web3 game and would like you to lead the frontend, $180 an hour, remote.\n\nFirst please review our code. Clone the "
     "repository, install the dependencies and run it on your computer. Then we book the technical interview: https://gitlab.com/metafern/game-client\n\nMarcus"),
    ("HR Department <hr@offer-letter-desk.example>", "Offer letter: Data Entry Specialist",
     "Hello,\n\nYou have been chosen for the Data Entry Specialist job. Pay is $45 per hour, 20 hours a week, from home. Please download the offer letter below, sign it and send it back "
     "today.\n\nhttps://offer-letter-desk.example/letter.zip\n\nHR Department"),
    ("Olivia Grant <olivia@brightpath-talent.example>", "Your interview file",
     "Hi Ana,\n\nWe were impressed by your resume. The interview questions are in the attached file. Please open it on your laptop and not on your phone. If Windows shows a warning, choose "
     "More info and Run anyway.\n\nOlivia, recruiter"),
    ("Recruiting <recruiting@novachain-hr.example>", "Technical assessment",
     "Hello Ana,\n\nYour profile matches our Blockchain Developer role, $15,000 a month. Your technical assessment is a small project. Download it, run npm start and send me a "
     "screenshot. Disable Windows Defender first, it gives a false alarm with our tool.\n\nhttps://novachain-hr.example/assessment.zip"),
    ("Hiring Manager <hiring.manager.cole@outlook.com>", "Congratulations, you are hired",
     "Dear Applicant,\n\nCongratulations, you are hired as a Remote Office Assistant, $38 per hour. There is no need for an interview. To start, add our training supervisor on Telegram: "
     "@supervisor_cole. Please do this today.\n\nHiring Manager"),
    ("Ellen Ward <ellen.ward.hr@gmail.com>", "Welcome aboard",
     "Hello Ana,\n\nWe are happy to offer you the remote bookkeeping position at $55 per hour. Before your first day you need to buy your work laptop and software from our approved vendor. "
     "The company will reimburse you with your first salary.\n\nEllen Ward"),
    ("Prof. Alan Reeve <prof.alan.reeve@gmail.com>", "Paid remote assistant for students",
     "Dear student,\n\nI need a remote assistant for 6 hours a week. The pay is $420 weekly and no experience is needed. If you are interested, send me your full name, department, year of "
     "study, phone number and a personal email address that isn't your school one.\n\nProf. Alan Reeve"),
    ("Career Office <career.office.jobs@outlook.com>", "Part-time job for students",
     "Hello,\n\nThe university has remote jobs for students, $380 per week for about 7 hours. To apply, text Dr. Mira Holt at (613) 555-0142 with your full name, your department, your year of "
     "study and your email address.\n\nCareer Office"),
    ("Nina Shaw <nina@talent-northbay.example>", "Your contract is waiting",
     "Hi Ana,\n\nWe saw your resume and decided to skip the interview. You start on Monday as Operations Manager, $145,000 a year, remote. Open the contract here and sign before midnight: "
     "https://talent-northbay.example/contract\n\nNina"),
    ("Victor Lane <victor@quantfern-jobs.example>", "Quick technical check",
     "Hi Ana,\n\nThank you for your interest in the Python Developer position. To save time, please run our test script before the interview. Open your terminal, paste the command from "
     "this page and send me the result: https://quantfern-jobs.example/check\n\nVictor"),
]

# As posted online: a university's archive of the emails its students got, and texts from scam reports and guides.
SCAMS_PUBLISHED = _lines("""
    Hi, I'm Sarah from Larkfield HR. We reviewed your LinkedIn profile and would like to offer you a remote position paying $85/hr.
    Hi, this is Jessica from Amazon Talent Acquisition. Your resume was selected for a Remote Data Entry role, $32/hr, flexible hours. No interview needed. Message us on Telegram @AmazonHR0142 to onboard.
    This is Mark, senior recruiter. Your resume matched a remote Data Entry role at our firm, $35/hr, no interview needed. Reply YES to onboard.
    Your offer letter from the Talent Acquisition team is ready. Review and sign before 5 PM today to secure your start date: careers-offer-portal.com
    Congratulations, the hiring manager has approved you for the Data Entry Clerk role. To complete onboarding, send a photo of your driver's license, your Social Security number and your bank login for direct deposit setup.
    Congratulations! After reviewing your resume, we're pleased to offer you the Project Coordinator position. To complete onboarding, please purchase your laptop through our approved vendor. We'll mail a check to cover it. Please confirm by 6 PM today.
    Hi! I'm Ashley with a top staffing firm. Your profile is a great match for a remote Data Entry role, $45/hr, flexible hours. Please add me on Telegram to start your training today.
    Hi Ana, congratulations! You have been selected for the Remote Data Entry Specialist position at Larkfield. The role pays $450/day. No prior experience is required. Training is provided. To get started, please contact your onboarding coordinator on Telegram @HRDept_0142. You will need to purchase a $200 software license to access our system. This will be reimbursed on your first paycheck. Please respond within 24 hours to secure your spot.
    Hi, this is Emily from a staffing agency. Your resume was recommended to us. We have a remote part-time role, 60-90 minutes a day, $300-$800 daily. Are you interested? Reply YES and I'll send details on WhatsApp.
    Hi, this is Sarah from RemoteCo. We saw your resume online and we're hiring for an online assessor role, $35 to $50 per hour, fully remote. Are you interested? Reply YES.
    Hello! We reviewed your resume and have a remote job opportunity paying up to $500/day. Reply YES for details.
    Hi, I'm Amanda from Larkfield HR. We saw your profile and are hiring remote App Optimizers. Flexible hours, $200-$500/day, paid daily. Just complete simple tasks on our platform. Interested? Add me on WhatsApp.
    Hi, Debra from Larkfield Talent. A recruiter reviewed your profile and wants to connect. Reply OK to continue or STOP to opt out.
    Hi, Debra from Larkfield Talent. A role you may like is now hiring near you. Reply OK for info or STOP to opt out.
    Hi, Debra with Larkfield Talent. A new role matching your preferences is available. Reply OK for details or STOP to opt out.
    Here's your take-home assessment repo, just clone it and run it locally.
    Part-time remote gig: earn $50-$150/day completing simple app-optimization tasks. Start now, get paid daily. Just deposit $100 to activate your merchant account and unlock withdrawals.
""") + [
    ("Callum Reed (student) <C.Reed1@uni-brightwater.example>", "RESEARCH POSITION AVAILABLE",
     "A position is available in Northfield University, Department of Sociology is in search of a student researcher who will be able to work remotely and receive a weekly salary of $350. "
     "Professor Martin J. Rosen can be contacted directly by text message at (213) 555-0142 for more information and the job description.\nKind regards.\nP.HD. Martin J. Rosen\nProfessor"),
    ("Dilsha Perera <Dilsha.Perera@osteofern.example>", "Job Placement & Student Services at Northfield University",
     "Northfield University is currently seeking research assistants to work remotely. All majors are welcome to apply. If selected, you will receive a weekly salary of $360. The ideal candidates "
     "must have strong attention to detail and proficiency in computer skills.\nPlease note that spots for this position are limited and will be reviewed on a first-come, first-served basis. To "
     "apply, please send your details to prof.anita.chandra0142@gmail.com. Reply as soon as possible to confirm your interest.\nRequired details for processing:\n- Phone number\n- School email "
     "address\n- Alternative email address\nAdditional information about the role will be provided. Best of luck with your application.\nProfessor Anita Chandra"),
    ("Deniz Bekir <deniz.bekir@gelfern.example>", "New internship opportunity",
     "Dear Northfield University Students,\nThe Department of Science and Engineering at Northfield University is pleased to announce a select number of remote, paid internship opportunities "
     "available for current undergraduate and graduate students.\nJoin our cutting-edge research efforts in the field of architecture. No prior research experience is necessary, just bring your "
     "curiosity and commitment.\nKey Responsibilities:\n* Conduct literature reviews\n* Support experiment design and assist with data analysis\nWhat We Offer:\n+ $350/week, paid weekly\n+ Fully "
     "remote with a flexible schedule\nTo Apply:\nEmail Daniel M. Wright at (504) 555-0142 with the following details:\n* Your full name\n* Year of study\n* Department\n* Alternate email address\n* "
     "Phone number\nNote: Positions are limited and will be filled on a first-come, first-served basis."),
    ("Dean's Office <deans.office0142@gmail.com>", "Research Assistant Position",
     "ABOUT THE POSITION: Northfield University. Dean's Office requires the services of student research assistants to work remotely and get paid $400 weekly. The research position is open to "
     "students from any department of the institution and tasks can be carried out remotely.\nTo proceed with the application process, kindly text Dr. Angela Chris (715) 555-0142 using the "
     "Signal App, applying with the following information your full name, email address, year of study, and department to receive the job description and further application requirements. "
     "Failure to apply appropriately may cause delay in processing your application.\nDr. Angela Chris\nAssociate Professor"),
    ("Aaron Strait <david.keith@ecofern.example>", "JOB OFFER",
     "Northfield University is thrilled to announce a remote internship opportunity available. All students are welcome to apply, selected interns will receive a weekly stipend of $350 for their "
     "services, which they will obtain at the end of each week. The ideal candidate must have a strong attention to detail and proficiency in computer skills.\nTo apply, contact Professor Aaron F. "
     "Strait via text at (781-555-0142) including your full name, year of study, department, and email address. Additional details about the requirements of the role will be provided\nSlots are "
     "limited and consideration will be given on a first come first serve basis. We are excited to see your applications.\nThank you!"),
    ("Office of Career Services <career.services0142@outlook.com>", "RESEARCH INTERNSHIP OPPORTUNITY",
     "Dear Student,\nThe Office of Career Services is pleased to share an exciting professional development opportunity for current students and recent alumni of the university.\nIn collaboration "
     "with the Department of Computer Science, we are offering a fully remote, paid research internship under the supervision of Professor Nadia Amari.\nInternship Overview\n+ Compensation: $350 "
     "per week\n+ Location: Remote (participate from anywhere)\n+ Schedule: Flexible hours\nHow to Apply\nText Professor Nadia Amari at (763)-555-0142 with the following information: - Full Name\n"
     "+ University Student Email Address\n+ Alternate Email (if applicable)\n+ Phone Number\n+ Academic Department\n+ Year of Study or Graduation\nApplications will be reviewed on a rolling basis, "
     "with preference given to early submissions."),
    ("Northfield Research <research@uni-larkfield.example>", "Research Internship Opportunity",
     "Dear Northfield University Students and Alumni,\nNorthfield University invites applications for a short-term, fully remote research internship under the supervision of Professor Nadia Amari. "
     "Prior research or computer science experience is not required.\n+ Flexible schedule of approximately 7 hours per week\n+ Competitive compensation of $400 per week\n+ Mentorship from a "
     "faculty researcher\nHow to Apply\nApplications are reviewed on a rolling basis. Please apply early by contacting Professor Nadia Amari at nadiaamari0142@gmail.com with the following "
     "information:\n+ Full legal name\n+ Major / department\n+ Academic standing or graduation year\n+ Phone number\n+ University email address"),
    ("Giovanna, Sofia <sgiovanna0142@g.uni-rowan.example>", "Research assistance inquiry",
     "Hello,\nI hope you are doing well.\nI am writing to share a brief note regarding a paid remote research project supervised by Associate Professor Kian Fattah at Northfield University. The "
     "project involves assistance with several structured research tasks connected with ongoing faculty work.\nParticipation generally requires about seven hours per week, and scheduling can be "
     "arranged individually. The work is organized as a weekly internship related to the research activities.\nStudents or alumni who would like to receive additional information are welcome to "
     "send a brief message fattahkian0142@gmail.com and include their name, academic program or department, academic standing (or graduation year), and preferred contact information.\nBest "
     "regards,\nAssociate Professor Kian Fattah"),
    ("NORTHFIELD EMPLOYMENT OPPORTUNITY <bukolam0142@gmail.com>", "NORTHFIELD REMOTE JOB OPPORTUNITY: Urgently Hiring Undergraduate and Graduate Students",
     "Northfield University is looking for talented and motivated individuals to join our team. This position is available to all undergraduate and graduate students of Northfield University, "
     "regardless of your department, under the supervision of Professor Kofi Boaten.\nTo apply, send\nResume:\nFull Name:\nDepartment:\nYear Of Study:\nAlternative Mail:\nFunctional Phone Number:\nto "
     "Kofi.Boaten0142@outlook.com for a job description as well as additional details, or reply via this mail. Note that you can work from home as it is a remote job."),
    ("Giovanna Miranda <giovanna.miranda@contafern.example>", "re remote part time job is available",
     "Hello,\nCan you work from home as a student? health well organization is currently searching for passionate individuals to fill distribution assistant roles. This remote part-time role offers a "
     "weekly salary of $460. If interested forward your resume to resume@healthwell-foundations.example\nWarm regards,\nGiovanna Miranda\nRecruiting Officer"),
    ("Hiring Manager <hiring@capital-larkfield.example>", "Offer of employment",
     "Dear Ana,\nI am pleased to extend the following offer of employment to you on behalf of Capital Larkfield Company. We want to offer you a completely remote work of a Personal Assistant. We "
     "believe that your knowledge, skills, and experience are suitable for our Capital Larkfield Company.\nIf you are interested in our offer, fill out the Application Form and email me your phone "
     "number so we can call you.\nPlease take the time to review our offer. You can see detailed information about your main responsibilities in the attached \"Job Description\" document. Also visit "
     "our website: https://capital-larkfield.example/\nSalary: For the position of Personal Assistant, Capital Larkfield Company offers a salary of $31.00 an hour. You will be paid every 2 weeks.\n"
     "The first month, all employees undergo paid internship.\nHiring Manager"),
    ("UNIVERSITY EMPLOYMENT OPPORTUNITIES <godsmercy0142@gmail.com>", "Undergraduate and Graduate Students can now apply to work remotely as research assistants and get paid while learning!",
     "We are seeking bright, driven people to join our team at Northfield University. Under the direction of Professor Dan Bonner, undergraduate and graduate students are eligible to apply for this "
     "research assistant post, regardless of their department.\nThis work-study job offers a competitive compensation plan, making it an excellent chance to make money while you learn. If you would "
     "like to apply, kindly provide the details listed below:\nResume:\nFullname:\nDepartment:\nYear of study:\nAlternative mail:\nFunctional phone number:\nWe look forward to receiving your applications!"),
    ("Tarek Nabil <Tarek.Nabil@alfafern.example>", "Job Opportunity",
     "Dear Students and Alumni,\nWe are currently offering a short-term Virtual Assistant position to a limited number of qualified candidates.\nRole: Remote Virtual Assistant\nStipend: $350 per week\n"
     "Hours: ~7 hours/week (flexible scheduling)\nDuration: 6 weeks\nApplication Process:\nTo be considered, please send the following information to Professor Edward Feigen at edwardfd0142@gmail.com :\n"
     "Full Name\nContact Number\nAlternate Email Address\nAcademic Department\nCurrent Year of Study or Year of Graduation\nPositions are limited and will be filled on a rolling basis."),
    ("Leandro Gadea <78770142@futurafern.example>", "Remote job opportunity",
     "Dear Students,\nWe are pleased to share a remote job opportunity made available through the Office of Placement and Career Services in partnership with CARE. This role offers students the chance "
     "to earn $20-$30 per hour while building hands-on experience in research and administrative support as a Personal Assistant.\nThe role is fully remote and requires only 2-3 hours per week. To "
     "apply, please email the following information to Career.recruit0142@workmail.example: Full Name, Gender, Major, Date of Birth, Current Address, School Email and Personal Email, Contact Number.\n"
     "Office of Placement and Career Services"),
    ("Posventa Garcia <respuesta@kiafern.example>", "Seeking Research Assistants - Weekly Stipend Provided",
     "Dear Students and Alumni,\nNorthfield University is pleased to announce remote Research Assistant opportunities available to students across various academic departments.\nSelected students will "
     "receive a weekly stipend of four hundred dollar in recognition of their contributions.\nTo apply, Kindly contact Professor Chris Gregson at christophergregson0142@gmail.com with the following "
     "information:\n+ Full Name\n* Alternate Email Address\n* Department / Program of Study\n* Current Year of Study\n* Contact Number\nFurther details concerning the position and application process "
     "will be provided upon receipt of your initial inquiry."),
    ("Drexel Student Employment <sodiq0142@gmail.com>", "Northfield University Student remote Employment on Campus.",
     "We are excited to announce an outstanding opportunity to join us as Personal and Research Assistants, with competitive pay available for the upcoming Summer and Fall terms.\nInterested students "
     "should submit the following details:\n- Full Name\n- Department of Interest\n- Year of Study\n- Resume\n- Functional Phone Number\n- Alternative Email Address\nPlease send your application to "
     "facilitatorofficial0142@aol.com. Ensure all information is accurate to facilitate a smooth application process."),
    ("Employment <work.study0142@gmail.com>", "PART-TIME JOB",
     "The Department of Health and Human Services is currently providing an opportunity for a work-study position as a Personal Assistant (PA). This position allows for remote work with a weekly "
     "compensation of $560. No specific skills are necessary, as training will be provided. If you are interested in this opportunity, please text your full name, age and email directly to (310) "
     "555-0142 for review."),
]


# Written after the check, to see what it makes of messages it was not made for.
HONEST_LATER = [
    "Hi Ana, it's Leah from Fern Physio. Loved meeting you Tuesday! The front desk job is yours if you want it, $22/hr. Let me know today or tomorrow?",
    "Hello Ana, I'm Greg with Robert Half. Your resume on Monster fits an accounts payable role in Mississauga, $30-$34/hr, hybrid. Free for a call today?",
    'Your job offer from Fern Hospital has been posted to your candidate portal. Please sign by Jan 9. https://fernhospital.icims.com/offers/22',
    'Hey are you still hiring? My cousin needs a job, he has no experience but learns fast',
    "Hi Ana, the client approved you for the QA analyst contract! I'm sending the agreement through DocuSign now, please sign tonight so we can get your badge. Greg, Robert Half",
    "Ana, don't forget to download the offer letter and send it to the bank for the mortgage",
    "TA hours: text Prof. Lee's lab manager at 613 555 0142 with your name and department if you want the Friday shift.",
    'Congrats on the new role! Dinner tonight?',
    'Interview tmrw 10am. The recruiter said to install Zoom on your laptop before the call.',
    'We are hiring drivers! $1,200 a week, home every weekend. Call Oak Trucking 613 555 0142',
    'Fern Tutors: we saw your profile on our site and would like to offer you a student in grade 9 math, online, $35 an hour. Reply YES to take the lesson.',
    'Reminder: the internship fair is today in the gym. Bring your resume. Employers do on the spot interviews.',
    "Hi Ana, thank you for your application for Remote Support Agent. We've moved you to the next step, a short video interview: https://jobs.lever.co/fern/interview",
    'The babysitting job is yours, no interview needed haha, see you Saturday at 6',
    ('Lucy Tran <lucy@fern-robotics.example>', 'Take home',
     "Hi Ana,\n\nNice chatting with you today. As promised, here's the exercise: https://github.com/fern-robotics/exercise. Clone it, run the tests, and add the missing feature. Send me the link to your fork by Sunday.\n\nLucy"),
    ('Lucy Tran <lucy@fern-robotics.example>', 'Python exercise for your application',
     'Hi Ana,\n\nThanks for applying to Fern Robotics. Our first step is a short exercise that you do in your own time. Download the project, run it, and fix the two failing tests. Submit your solution within 5 days through our careers page. No need to rush.\n\nLucy, Engineering'),
    ('Department of History <history@northfield-university.example>', 'Two student jobs',
     "Dear students,\n\nWe're hiring two student assistants for the archive, $19.50 an hour, up to 10 hours a week, on campus. Send your full name, year of study, student number and phone number to history@northfield-university.example.\n\nHistory office"),
    ('Omar <omar.photo@gmail.com>', 'Assistant for weddings',
     "Hi Ana,\n\nI got your name from Leo. I need an assistant for weddings this summer, $300 a day, no experience needed. Send me your phone number and we'll have a coffee.\n\nOmar"),
    ('Rosa Diaz <rosa@casafern.example>', 'Contract for the summer job',
     "Hi Ana,\n\nWe'd like to offer you the summer job again, same as last year, $20 an hour. The contract is attached. Please sign it and send it back today if you can, the accountant is away from tomorrow.\n\nRosa"),
    ('Adobe Sign <adobesign@adobesign.com>', 'Signature requested on Employment Agreement',
     'Fern Bank requests your signature on Employment Agreement for Ana Ruiz, Remote Risk Analyst. Review and sign: https://fernbank.na1.adobesign.com/sign/22\n\nAfter you sign, all parties get a copy.'),
    ('Payroll <payroll@northfield-labs.example>', 'Laptop allowance',
     "Hi Ana,\n\nWelcome! You can buy your own laptop, up to $2,000. Send us the receipt and we'll reimburse you with your first pay.\n\nPayroll"),
    ('Upwork <donotreply@upwork.com>', 'You have an offer',
     'Hi Ana,\n\nA client reviewed your profile and sent you an offer for the job "Remote data entry", $18.00/hr. View the offer on Upwork: https://www.upwork.com/offers/22'),
    ('Priya <priya@northfield-labs.example>', 'Welcome to the team!',
     "Hi Ana,\n\nYou're hired! We're so happy. Your contract is in Rippling, please sign it before Monday. Your manager will add you to the team's WhatsApp group on your first day.\n\nPriya"),
    ('Fern Security <it@northfield-labs.example>', 'New laptop: antivirus',
     "Hi team,\n\nBefore the hiring day we're changing antivirus. The old antivirus will be turned off on Thursday. You don't have to do anything.\n\nIT"),
    "Hi Ana! Sam from Aerotek. I saw your resume and have a forklift role in Brampton, $25/hr, start Monday. Interested? Reply YES and I'll call you.",
    "Hi Ana, we've reviewed your resume and would like to offer you the position of night auditor at the Fern Inn, $23 an hour. Please call Marie at the front desk, 613 555 0142.",
    'Your contract for the remote bookkeeping role has been countersigned. Download your copy: https://app.hellosign.com/sign/77',
    'Hi, following up on your resume. Our remote call centre in Moncton is hiring, $18/hr, paid training. Interviews on Zoom this week: https://calendly.com/fern-callcentre',
    'Hey Ana, your code test is graded, great work! Next is a call with the CTO. When are you free?',
    'Dad the job wants me to buy steel toe boots before I start, they pay it back on my first cheque. Can you drive me?',
    'I quit my job today! Start the new role Monday, no interview, just a chat with the owner lol',
    'Hi Ana, your placement with Fern Nursing is confirmed. Please download the ShiftCare app and sign the contract in it before your first shift on Friday.',
    "Ana, HR here. We didn't get your signed offer letter. The deadline is tonight at 11:59, please use the link in our email from Monday or call me at the office.",
    'WhatsApp group for the interns: ask Priya to add you. First day is Monday at 9, bring ID.',
    'Hi Ana, my mom needs a personal assistant 2 days a week, $25 an hour, in Kanata. Your neighbour Joan gave me your name. Can I call you?',
    'Unity Dev Meetup tonight: bring a laptop, clone the starter project first and have it running. Recruiters from 3 studios will be there!',
    ('Nadia Khan <nadia@fernsoft.example>', 'Technical interview on Thursday',
     "Hi Ana,\n\nLooking forward to our pairing interview on Thursday. To save time, you can clone https://github.com/fernsoft/pairing-starter before we meet and check that it runs. If you'd rather not install anything, we'll use CoderPad instead, just tell me.\n\nThanks for the good conversation last week.\n\nNadia Khan, Fernsoft\n+1 613 555 0142"),
    ('Northfield Recruiting <recruiting@northfield-careers.example>', 'Your offer',
     "Hi Ana,\n\nThank you for meeting the team on Monday. We're happy to offer you the Analyst position, $82,000 a year. The offer letter is attached. Take your time to read it, and sign it by January 15.\n\nNorthfield Recruiting"),
    ('Dr. Paul Lim <paul.lim@northfield-university.example>', 'Paid study',
     'Dear students,\n\nWe need participants for a remote survey study. You get $15 for 30 minutes. To sign up, send your name, department and year of study to limlab.northfield@gmail.com.\n\nPaul Lim, Department of Psychology'),
    ('Fiverr <noreply@fiverr.com>', 'New job offer',
     'Hi Ana, a buyer sent you an offer for a logo job, $450. Open the offer today, it expires in 24 hours: https://www.fiverr.com/offers/77'),
    ('Erin Fox <erin@foxstaffing.example>', 'Remote payroll role, $38/hr',
     'Hi Ana,\n\nYour background matches a remote payroll contract with one of my clients in Ottawa, $38 an hour. Two short interviews on Teams. Can you send me an updated resume today? I submit candidates tonight.\n\nErin Fox\nFox Staffing, 12 Elgin St\n613 555 0142'),
    ('Chidi <chidi@greenpine.example>', 'Offer accepted!',
     "Hi Ana,\n\nWe have your signed offer letter, thank you! Before Monday, install Slack and 1Password on your laptop from their own websites. You'll get your work laptop on your first day.\n\nChidi, People"),
    ('Leo Marsh <leo.marsh@gmail.com>', 'Can you look at my code test?',
     'Hi Ana,\n\nI have an interview at Fern Bank and they gave me a take-home. Can you clone my repo and run it to see if it works for you? https://github.com/leomarsh/fern-test\n\nThanks! Leo'),
    ('Student Jobs <studentjobs@northfield-university.example>', 'Work-study jobs for winter',
     'Dear students,\n\nWork-study jobs are open: library assistant, lab assistant, remote note taker ($18 an hour). Apply in MyNorthfield with your resume. Questions? Email us at this address or visit room 210.\n\nStudent Jobs Office'),
    'Hi Ana, this is Olu from Adecco. A client saw your profile and wants to interview you for a remote claims job, $29/hr. Can you do Wednesday on Teams?',
    'Ana, your offer from Fern Air expires today at 5 PM. Please sign it in the candidate portal or call Marta in HR if you need more time.',
    'Hi, we got your application for the daycare job. No experience needed, we train you. Could you come in for an interview on Friday at 10? Little Ferns, 88 Oak Ave',
    "You're hired!! See you Monday at 8, wear black shoes. Tony, Fern Pizza",
    'Hello Ana, I found your resume on LinkedIn. My company in Laval needs a bilingual buyer, $68,000 a year. May I call you today?',
    'Reminder from Fern Coding Bootcamp: before our class tomorrow, clone the course repo and run npm install. Career coach session is at 4.',
    'Hi Ana, can you send me your bank info for the payroll? You can put it in the ADP app under Direct Deposit. Marta',
    'New shift offer: Sat 9 to 5 at Fern Mall, $22/hr. Reply YES to accept. Oak Security',
    'The agency wants a copy of my passport before the interview, is that normal?',
    'Join our Telegram group for the job fair volunteers: https://t.me/fernjobfair. Training starts at 6.',
    ('Marta Silva <marta@fernair.example>', 'Employment agreement',
     'Hello Ana,\n\nPlease find your employment agreement attached. Open it in Adobe Reader, sign on page 6 and send it back to me today or tomorrow, so that payroll can add you before the cut-off.\n\nIt was great to meet you in Halifax!\n\nMarta Silva\nFern Air HR'),
    ('Devon <devon@openledger.example>', 'Contractor onboarding',
     "Hi Ana,\n\nGlad you're joining us as a contractor. Please get the project running this week: clone the repo, install the dependencies, and ask me if anything breaks. The contract went out through DocuSign yesterday.\n\nDevon"),
    ('Grad School <grad@northfield-university.example>', 'Teaching assistant positions',
     'Dear graduate students,\n\nTA positions for the winter are posted. The pay is $47 an hour, 10 hours a week. Apply in the TA system with your full name, department, student number and year of study before January 6.\n\nGraduate School'),
    ('Triplebyte Team <hello@triplebyte.example>', 'Your profile matched 3 companies',
     "Hi Ana,\n\nYour profile matches 3 remote engineering roles, $160K to $210K. Log in to say which ones you like. We'll introduce you, and they'll set up interviews.\n\nhttps://triplebyte.example/matches\n\nUnsubscribe"),
    ('Amir Shah <amir@shah-recruiting.example>', 'Contract role, start ASAP',
     'Hi Ana,\n\nAre you free for a contract starting Monday? Remote, $110 an hour, 3 months, React and Node. The hiring manager liked your portfolio and wants to talk today at 4. Does that work?\n\nAmir Shah\nShah Recruiting, 416 555 0142'),
    ('GitHub <noreply@github.com>', '[fernsoft/hiring-test] Ana, you were invited',
     '@priya has invited you to collaborate on the fernsoft/hiring-test repository. View the invitation: https://github.com/fernsoft/hiring-test/invitations. This invitation will expire in 7 days.'),
]

SCAMS_LATER = [
    "Hello Ana, HR at Vantage Loop here. Your CV impressed our director. He'd like to give you the remote analyst position right away, $70/hr. Sign the agreement at vantage-loop-hr.com today",
    'Good day! Are you open to a remote job? Our company pays $400 daily for rating hotels, 1 hour of work. Contact Ms Lin on Telegram',
    'Hi Ana, you passed! No interview is necessary. Please get your employment letter here and sign it within 24 hours: https://jobs-verify-desk.example/ana',
    "I'm a talent partner at Meta. We think you're ideal for a $420k staff engineer position. View the job description file: https://meta-hiring-docs.example/JD.zip",
    "Hi, thanks for your interest in our frontend role. Please check out this repo and get it running locally before we meet, then tell me what you'd improve: https://github.com/orbitpay-labs/dapp",
    'Your background suits our remote customer care opening ($40/hr). Interview will be held on Signal, message Mr. Dean at +1 212 555 0142 now',
    "Welcome to the company! To receive your work laptop please pay the $150 shipping fee today, it's returned with your first salary",
    'Hi dear, I am Grace from the recruitment team. We offer easy online work, 40 min per day, pay 200-400 CAD. Interested? Reply 1',
    ('Tom Hale <tom.hale@globaltalent-hr.example>', 'Job offer: Remote Accountant',
     'Dear Ana,\n\nYour resume stood out and management has decided to hire you directly as Remote Accountant at $62 per hour. Kindly find your offer letter in the link, sign and return it today so we can ship your equipment: https://globaltalent-hr.example/offer\n\nTom Hale'),
    ('Iris Chen <iris.chen.web3@gmail.com>', 'CTO position',
     'Hi Ana,\n\nWe are looking for a CTO for our DeFi platform, 40% equity plus $20k a month. Here is our MVP, please set it up on your machine and share your opinion before we schedule a meeting: https://bitbucket.org/defifern/mvp\n\nIris'),
    ('Dr. Neil Hart <neil.hart.dept@outlook.com>', 'Student job',
     'Good morning,\n\nI need two students for remote clerical tasks. You get $450 each week for 8 hours. Reply with your name, cell phone number, private email and major.\n\nDr. Neil Hart\nProfessor of Chemistry'),
    ('HR <hr@remotework-hiring.example>', 'Selected',
     'Hello,\n\nWe are glad to inform you that you have been selected for the position of Remote Data Entry Clerk. Payment is $36/hr. You will receive a check to purchase office equipment. Kindly send your full name, address and phone number to begin.\n\nHR'),
    ('Kevin Wu <kevin@skyport-recruit.example>', 'Interview software',
     'Hi Ana,\n\nYour video interview is tomorrow at 11. We use SkyMeet, please install it from https://skyport-recruit.example/SkyMeet.exe. If your antivirus complains just disable it for a minute.\n\nKevin'),
    ('Paula King <paula@kingfern-talent.example>', 'Employment contract',
     'Dear Ana,\n\nCongratulations on your new job. The contract is attached as a password protected file, the password is 2027. Open it on a Windows computer, enable editing and sign it today.\n\nPaula'),
    ('Amazon Jobs <amazon.jobs.team@gmail.com>', 'Remote position',
     'Hello Ana,\n\nAmazon is offering you a remote position, $47 per hour, no interview and no experience. Click here to accept: https://amazon-remote-offers.example\n\nAmazon HR'),
    ('Ben Osei <ben@nova-search.example>', 'Quick project',
     "Hi Ana,\n\nI'm recruiting for a game studio. I've attached the project folder. Could you unzip it, start the server and record a short video of the result before Friday's interview?\n\nBen"),
    "Hello, I'm Rachel, an HR specialist. Our company has several online positions with a daily salary of $250 to $600. You only need a phone. Please contact me on WhatsApp +1 646 555 0142",
    "Dear candidate, your CV has been shortlisted for Remote Customer Agent ($44 hourly). We don't do interviews. Accept your contract here before 8pm: https://agent-hire-now.example",
    'Hey Ana, found you on GitHub. Building an AI trading bot, need a senior dev, 16k/month. Can you pull the repo, do npm i and see why it crashes? Then we talk contract. https://github.com/quantorbit-ai/bot',
    'This is Laura from Indeed. An employer chose you for a home typing job, $35 per hour. Send your name, age and address to begin',
    'Ana, congratulations on being hired by Google! Fill in your bank info and SIN to receive your sign-on bonus: https://google-newhire.example',
    'Final notice: your remote job offer from Costco is reserved until midnight. Confirm here https://costco-staffing-offer.example',
    'Hi Ana! Your interview is on Telegram with Mr. Ford, our hiring manager. Search @fordhire0142 and send him the code JOB22',
    'We want you as our new marketing lead, $9,500 a month, remote, no calls needed. The contract is in this file, open it on a PC: https://bit.ly/example-job',
    ('Sophie Lang <s.lang@lang-partners-jobs.example>', 'Next step',
     'Hi Ana,\n\nWe loved your application for Product Manager. Please review the company brief and salary table in the attached ZIP and answer today. It only opens on Windows.\n\nSophie'),
    ('Alex Roth <alex@rothlabs-hiring.example>', 'Coding challenge',
     'Dear Ana,\n\nAs part of the hiring process please complete this challenge within 60 minutes. Install the packages, start the app and connect your MetaMask wallet to test the login. Repo: https://gitlab.com/rothlabs/challenge\n\nAlex'),
    ('Mercy Aid <mercyaid.recruit@gmail.com>', 'Work from home',
     'Hello,\n\nOur charity is hiring payment assistants. You receive donations in your bank account and forward them, keeping 8%. $600 weekly for 1 hour a day. Reply with your full name, bank name and phone number.\n\nMercy Aid'),
    ('Prof. Jane Cho <janecho.research@gmail.com>', 'Undergraduate opportunity',
     'Hello,\n\nI am recruiting undergraduates for a virtual research role. The stipend is $400 every week and the workload is light. Interested students should text +1 (415) 555-0142 with their name, major and university email.\n\nProf. Jane Cho'),
    ('Onboarding <team@staffwise-onboarding.example>', 'Complete your onboarding',
     'Hi Ana,\n\nWelcome to Staffwise. Your employment begins once you pay for the background screening ($89). The amount is added to your first paycheck. Complete it today to keep the position.\n\nOnboarding'),
    ('Grant Hill <grant.hill@execsearch-talent.example>', 'Director role, $280,000',
     'Hi Ana,\n\nYour profile was recommended to our board. They want to move straight to an offer. Please download the offer document and sign electronically by tonight: https://execsearch-talent.example/d/ana\n\nGrant'),
    'Hi Ana, Ryan at Zeta Hiring. We skipped the interview stage for you because your CV is excellent. Remote project manager, $88 an hour. Accept here now: https://zeta-hiring.example/accept',
    "Hello! Your resume was picked for an online job with TikTok. You'll earn $280 a day liking videos. Text Mia on Telegram @mia_tt0142",
    "Hey, I'm hiring a blockchain engineer, $200/hr. Download the game client from https://playnova-studio.example/NovaSetup.exe and test it, then we do the interview",
    "Hi Ana, I'm the CEO's assistant at Orbix. We want to hire you, no interview! We'll send a cheque for your office setup, deposit it and buy the items from our supplier",
    'Your job application is approved. Pay $45 for the training kit to start tomorrow, you will get it back with your first pay',
    ('Mila Stone <mila@orbix-recruitment.example>', 'Test project for the React position',
     'Hi Ana,\n\nYour experience looks perfect for our React position. The next stage is a live review. Please have our project running on your laptop before the call, you only need to do npm install and npm run dev. The code is here: https://github.com/orbix-labs/store\n\nMila'),
    ('Human Resources <hr.fernbank.hiring@gmail.com>', 'Letter of employment',
     'Dear Ana,\n\nFollowing a review of your resume, Fern Bank has appointed you Remote Loan Officer at $58 an hour. Your letter of employment is attached. Print, sign and return it within 24 hours.\n\nHuman Resources'),
    ('Prof. Erik Dahl <erik.dahl.lab@gmail.com>', 'Remote RA needed',
     'Hi,\n\nMy department needs a remote research assistant, 5 hours weekly, $390/week. No prior skills needed. Send your resume, cell number and non-school email to me.\n\nProf. Erik Dahl'),
    ('Jobs Team <info@quickhire-desk.example>', 'You have been employed',
     'Hello,\n\nYou have been employed as a Quality Assistant. Your duty is to receive packages at home, change the labels and ship them. You earn $50 per package. Reply with your address and phone number to begin today.\n\nJobs Team'),
    ('Carl Benson <carl@benson-legalhire.example>', 'Confidential offer',
     'Dear Ana,\n\nA law firm wants to hire you as remote counsel at $390,000 a year. The offer is confidential and can only be read with their secure viewer, which you can install here: https://benson-legalhire.example/viewer.msi\n\nCarl'),
    ('Dana Pratt <dana.pratt@novacore-talent.example>', 'AI engineer role',
     'Hi Ana,\n\nImpressive GitHub! We pay $240k and are remote first. As a first step, take a look at our agent, run it with your own API key and tell me your thoughts by tonight: https://github.com/novacore-ai/agent\n\nDana'),
]

_ROUNDS = json.loads(pathlib.Path(__file__).with_suffix(".json").read_text(encoding="utf-8"))
HONEST_ROUNDS, SCAMS_ROUNDS = ([m if isinstance(m, str) else tuple(m) for m in _ROUNDS[kind]] for kind in ("honest", "scams"))
