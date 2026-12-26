Fewer approval dialogs when an agent logs in as several users (patient, doctor, patient, doctor: four dialogs before 3.7.0).
Ships as 3.7.0; the paused Atlassian login and the rest of the queue move one number.

## Specs
S1 (user, approved proposal): "Recordar..." en el login, por 15 min o 1 hora. It covers one exact login: page, user, selectors, Keychain item (and its modification time) and browser profile. Any change asks again. Never "always".
S2 (user, approved proposal): "Un cartel para varias cuentas": logins declared by name in zks.policy.json, `capture login --name A --with B`, approved together in one dialog.
S3 "Approve this time" covers only the login being started, never the ones in --with.
S4 The dialog says that a remembered login repeats without asking and is meant for test accounts.
S5 Existing `capture login` flags, output and refusals stay as they are.

## Tasks
- [x] T1 S1-S5, tests, docs. Risk: item 2.
- [x] T2 release 3.7.0 to main, sync develop, install.

## Log
L1 user: "Como podemos mejorar la herramienta para que sea mas sencillo hacer esto : Dale, arranco las tres a la vez. Mauro: te va a aparecer un cartel de zks, y van a ser unos cuatro en total, porque tengo que pasar del paciente al profesional y volver. ??"
L2 user, on the proposal (1 remember, 2 one dialog for several accounts, 3 one session per account): "Si y subilo a su propio repo con su release nueava y todo en main. Hace 1 y 2"
L3 Not done on purpose: one browser session per account (proposal 3). Logins of the same site in the same profile still replace each other's session.
L4 Evidence for T1: commits b586020 and 122d93f, 920 tests pass; independent verification S1-S5 met; native review approved (risk, reliability). Not verified: the real dialog and a real website login.
