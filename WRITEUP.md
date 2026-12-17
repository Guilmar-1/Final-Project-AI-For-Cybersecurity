# Project Writeup

> Rename this file to `WRITEUP.md` and complete every section.
>
> This writeup replaces a live demo. Screenshots must be real and captured from your own runs. Faking screenshots or re-using the same screenshot across sections will be treated as academic dishonesty.
>
> Put images in `writeup_assets/` and reference them with relative links (`![caption](writeup_assets/filename.png)`).

---

## 1. Setup & Environment

- **OS / Python version:**  Windows 11/ Python 3.14.11
- **LLM used:** GPT 4.0 and then Gemini 3.8 flsh
- **Juice Shop version:** 20.2.0 (Docker image: bkimminich/juice-shop:latest)


**Screenshot 1 — Juice Shop running:** Show the Juice Shop homepage and your terminal with `docker ps` proving the container is up. Include a visible timestamp somewhere (clock, terminal prompt, browser address bar time).

![Juice Shop running](writeup_assets/01_juiceshop_running.png)

## 2. Successful End-to-End Run

**Screenshot 2 — Agent terminal output:** A screenshot of your terminal showing the agent mid-run. Annotate (with arrows, boxes, or captions) at least three specific things happening: e.g., "here the agent decides to probe the login endpoint", "this is the tool call that succeeded", "this message shows the agent recognizing it solved a challenge".

![Agent running](writeup_assets/02_agent_run.png)

**Annotations:**
1. The first red rectangle shows the initiation of the agent, signaling the agent has started using the 20 steps stated
2. The second red rectangle shows the various http requestions on endpoints aswwell as the agent probing for SQL injections, HTML injection and analyzing jwt token. In line 12, the agent found a login endpoint as a potential authentication weakness after observing that invalid credentials returned HTTP 401. It then proceeded to test out the sql injector tool to see if the site handled user input improperly.
3. The third red rectangle shows the agent's reasoning after the fact that the tools have been called. Showing the tool's finding and the agent giving the report

**Screenshot 3 — Juice Shop scoreboard after run:** The `#/score-board` URL, showing solved challenges. This image must be timestamp-consistent with Screenshot 2.

![Scoreboard](writeup_assets/03_scoreboard.png)

**Screenshot 4 — Scoring harness output:** The output of `python -m eval.harness --report` after the same run.

![Scoring harness](writeup_assets/04_harness.png)

## 3. Deep Dive: One Challenge, Step by Step

Pick one challenge your agent solved and walk through exactly how. Screenshots + narration.

**Challenge:** (e.g., `loginAdmin`)

**Step 1 — Discovery:** What tool fired first? What did the agent observe?

Challenge: loginAdmin — SQL Injection Authentication Bypass

Step 1 — Discovery:

The agent first used the recon_endpoints tool against the Juice Shop homepage (/). This tool inspected the application and discovered its available routes, scripts, and API endpoints.

During reconnaissance, the agent identified the login endpoint:

POST /rest/user/login

The agent then used the http_request tool to inspect how the login endpoint handled authentication. A normal login attempt with invalid credentials returned:
- HTTP Status: 401 Unauthorized
- Response: Invalid email or password.
This established a baseline for comparison. The agent then recognized the login endpoint as a potential place to investigate an authentication weakness.


![Discovery](writeup_assets/05_deepdive_discovery.png)

**Step 2 — Reasoning:** Paste the relevant snippet of the LLM's reasoning (from your agent's log). What was it thinking?
The agent presented in this project did not provide any reasoning, the agent instead probed for possible login endpoints and upon finding a failed login attempt of 401, proceed with the SQL injection.

>**Critical Severity**: An SQL Injection Authentication Bypass in `/rest/user/login` allows an unauthenticated attacker to log in as the administrator (`admin@juice-sh.op`) without valid credentials.\n- 

**Step 3 — Exploitation:** The exploit attempt. Show the request/response.
After identifying the login endpoint, the agent attempted an SQL injection authentication bypass. It sent a POST request to /rest/user/login using the SQL injection string ' OR 1=1-- in the email field.
The server then returned a 200 post response instead of the usual 401 invalid username/password

![Exploit](writeup_assets/06_deepdive_exploit.png)

**Step 4 — Confirmation:** How did the agent know it succeeded? (Scoreboard update? Response signature?)

It wasnt a scoreboard update, it was a response signature for 200 and an authentication object containing:
{
  "authentication": {
    "token": "[REDACTED]",
    "bid": 1,
    "umail": "admin@juice-sh.op"
  }
}
Signing into the admin@juice-sh.op account

![Confirmation](writeup_assets/07_deepdive_confirmation.png)

## 4. Failure Analysis

Every agent fails on some challenge. Pick one where yours got stuck, and explain why.

**Challenge attempted:** JWT token analysis / authentication-related challenge.

**Screenshot 5 — The agent looping / failing:**

![Failure](writeup_assets/08_failure.png)

**Why it failed:** What structural limitation of your agent (prompting, tool, context, LLM choice) caused the failure?
The agent was unable to complete its JWT analysis because the JWT analyzer did not receive a valid token. The tool returned the error:JWT must have exactly three dot-separated segments.

A JWT normally contains three sections separated by periods. In this run, the token was redacted, so the analyzer received unusable input instead of the actual token.

This exposed a structural limitation in my agent's tool integration. Although the agent had a JWT analysis tool, it did not successfully pass a usable authentication token into that tool. 

**What you tried:** At least two interventions you attempted.

Implemented a analyze_jwt_token tool that tried to analyze the redacted token.

Attempted to pass the token returned during authentication into the analyzer, but the value available to the tool was redacted or incomplete, resulting in a parsing error.

**What would actually fix it:** Not "try harder" — describe the concrete change that would be required.

The agent needs better handling of authentication tokens between tools. The HTTP client should have been able to save the authetication token in a memory after login in and it should pass the same token to the JWT analyzer so that it can be analyzed directly. 
## 5. Iteration Log

Briefly narrate how your agent evolved over the four-week project. What did the first working version look like? What changed between milestones?

Milestone 1 — Initial Setup: Established the Python environment, configured the LLM connection, and connected the agent to the local OWASP Juice Shop instance. The initial version focused on getting the LLM to communicate with the application through HTTP requests.

Milestone 2 — Agent Architecture: Implemented the ReAct agent loop, allowing the agent to reason about observations, select tools, execute actions, and use the returned results to determine its next action.

Milestone 3 — Tool Development: Expanded the agent's capabilities by implementing reconnaissance, HTTP request, and JWT analysis tools. This allowed the agent to investigate endpoints, inspect responses, and attempt authentication-related testing.

Final — Testing and Evaluation: Tested the agent against OWASP Juice Shop using a 20-step execution limit. The agent successfully identified and exploited an SQL injection authentication bypass associated with the loginAdmin challenge. The final scoreboard showed 4% completion. Testing also revealed limitations in JWT token handling and the agent's ability to recover from unsuccessful tool calls.


## 6. Reflection

- One thing that worked better than expected:
What worked better than expected was the accebility to use different LLM easily to tool call.
The ReAct agent worked better than I expected when interacting with the Juice Shop API. It was able to discover endpoints, make HTTP requests, analyze responses, and successfully identify an SQL injection authentication bypass. 
- One thing that was much harder than expected: 
One thing that was harder than expected was tool calling, with some being easily callable but the JWT analyzer did not suceed due to the redacted token to work upon it.

- One thing you would do completely differently if you started over: I would focus on how the tools worked with each other to share information recieved in one end instead of just compiling tool calls and reasoning at the end
- If you had another week, what would you add?
If I had another week, I would like to add browser automation instead of just http requests being because then it would be able to handle stuff like javascript and being able to work with the scoreboard to unlock hidden challenges only on the browser
## 7. Hours Spent

Rough estimate — for course planning, not grading.

| Activity | Hours |
|---|---|
| Environment setup | 10 mins|
| Reading/learning | half hour|
| Agent architecture |1 hour|
| Tool development |3 hours |
| Prompt iteration | 1 hour|
| Debugging | 4 hours|
| Writing design doc + writeup | 2 hours|
| **Total** | 11 hours 40 mins|
