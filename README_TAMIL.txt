CALL TRACKER - UPDATE PACKAGE

Indha update-la serkkappattullavai:
1. Admin Reports - Excel + PDF export.
2. Employee Login - My Profile.
3. Admin - Cheque Pending record create / view / status update / delete.
4. Employee My PACCS - assigned PACCS-oda pending cheque details view.
5. Employee My Reports - thanathu own call reports mattum; Excel + PDF export.
6. Existing left-side menu design thodarndhu irukkum.

MUKKIYAM: Mudhalil backup eduthukkollunga.
- C:\Users\User\Documents\CallTracker\src\server.js
- C:\Users\User\Documents\CallTracker\public\index.html

STEP 1 - ZIP extract pannunga.

STEP 2 - SQL migration run pannunga.
Extract pannina folder-la irukkum calltracker_changes.sql-ai project root-ku copy pannunga:
C:\Users\User\Documents\CallTracker\calltracker_changes.sql

Command Prompt:
cd C:\Users\User\Documents\CallTracker
psql -h 127.0.0.1 -U postgres -d calltracker -f calltracker_changes.sql

Output-la CREATE TABLE / CREATE INDEX / COMMIT varanum. Table already irundhaal IF NOT EXISTS nala existing records delete aagathu.

STEP 3 - Backend replace pannunga.
ZIP-la irukkum src\server.js-ai indha idathil replace pannunga:
C:\Users\User\Documents\CallTracker\src\server.js

STEP 4 - Frontend replace pannunga.
ZIP-la irukkum public\index.html-ai indha idathil replace pannunga:
C:\Users\User\Documents\CallTracker\public\index.html

STEP 5 - Server restart.
Server run aagum Command Prompt window-la Ctrl+C press pannunga. Pinbu:
cd C:\Users\User\Documents\CallTracker
node src\server.js

DATABASE CONNECTION SUCCESS varanum.
Browser:
http://localhost:5000

Excel/PDF library CDN-la iruppathaal, export buttons use seiyyumbodhu internet connection thevai.

Employee privacy: My Profile-la salary details kaattappadadhu. Employee report API logged-in employee-oda call records mattum return pannum. Employee My PACCS-la avarukku assign seitha PACCS-kku sambandhappatta cheque details mattum display aagum.

Indha version innum local computer-la thaan run aagum; online hosting deployment idharku pinbu separate-a seiyya vendum.

ADDITIONAL CHANGES - ADMIN EDIT OPTIONS
- Employee list has Edit: employee ID, name, mobile, designation, basic salary, allowance, active status.
- PACCS list has Edit: PACCS code/ID, PACCS name and active status.
- Permanent Assignments has Edit: replace the assigned PACCS for the same employee; existing minimum 5 and maximum 25 rules still apply.
- No database migration is needed for these edit options; the existing columns are updated.

Replace src/server.js and public/index.html from this ZIP after backing up your current files, then restart with node src\server.js.
