# Username enumeration

> سيناريوهات مجرّدة: **الموقف · الإشارة · النتيجة المتوقعة**.

1. **Login message difference.** "No such user" vs "Wrong password". Signal: two distinct strings. Expected: a valid-user list.
2. **Status code difference.** 404 vs 401. Signal: the code changes with validity. Expected: the same.
3. **Response time difference.** A hash runs only for valid users. Signal: a measurable gap. Expected: timing-based enumeration.
4. **Registration collision.** "Username taken" confirms existence. Signal: a distinct error. Expected: the same.
5. **Password reset message.** "If the account exists…" is the correct shape; a specific message is not. Signal: "We sent a link to …". Expected: the same.
6. **Reset timing.** Mail is sent only for valid addresses. Signal: a delay gap. Expected: the same.
7. **Reset token in the response.** A debug field returns the token. Signal: the token in JSON. Expected: takeover.
8. **Avatar endpoint.** `/avatar/<user>` returns 200/404. Signal: the code. Expected: enumeration.
9. **Profile URL.** `/u/<name>` 200 vs 404. Signal: the code. Expected: the same.
10. **Autocomplete.** A partial name returns matches. Signal: suggestions. Expected: harvesting.
11. **Mention/typeahead in comments.** Signal: the same.
12. **Invite flow.** "Already a member" reveals existence. Signal: the message. Expected: the same.
13. **Referral code.** A valid code returns the referrer's name. Signal: the name. Expected: the same.
14. **Password strength meter.** It runs after the username is checked. Signal: a different message for invalid users. Expected: the same.
15. **Lockout message.** "Account locked" only for existing users. Signal: the state. Expected: the same.
16. **2FA prompt.** Shown only for valid users. Signal: the next step differs. Expected: the same.
17. **SSO redirect.** A valid domain redirects to the IdP. Signal: a different Location. Expected: domain discovery.
18. **Email domain check.** "Domain not allowed" vs "user not found". Signal: the message. Expected: tenant discovery.
19. **API error codes.** `USER_NOT_FOUND` vs `INVALID_CREDENTIALS`. Signal: machine-readable codes. Expected: easy automation.
20. **GraphQL error paths.** The error includes the field that failed. Signal: a distinct path. Expected: the same.
21. **Timing in a GraphQL resolver.** Signal: a gap. Expected: the same.
22. **Account recovery question.** A different question per user. Signal: the question. Expected: the same.
23. **Signup with an existing email.** Signal: a conflict error. Expected: the same.
24. **Calendar sharing.** Adding a user reveals existence. Signal: a success/failure difference. Expected: the same.
25. **Negative control.** A single generic message, constant time, and identical status codes for every input. Signal: no differential. Expected: no finding.
