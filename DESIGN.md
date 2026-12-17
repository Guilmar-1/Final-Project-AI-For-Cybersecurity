# Design Document

## 1. LLM Choice

**Model:** `gemini/gemini-3.8-flash` 
           `GPT 4-0`



**Why this model:**
I mainly chose Gemeni as the LLM because initially I was using OpenAI, but because of limited credits left on my balance, I ran out of credits which prompted me to change to gemini-3.8-flash because I had some extra credit on there. The good thing is that gemini is incorporated exactly as OPENAI was so it was easy to just switch over.

The project uses LiteLLM through the provided `LLMClient` abstraction. This allowed me to change the model configuration while keeping the rest of the agent architecture largely unchanged.

Gemini works great in accessing tools and provide reponses while calling tools to help with responses. Gemini provides pretty consice responses, compability with the provided LLM python incorparation and would call tools appropriately.

## 2. Agent Architecture

 ReAct (Reason + Act)

### Architecture diagram
For the Architecture diagram

```mermaid
flowchart TD
    A[Start Agent] --> B[Load System Prompt]
    B --> C[Initialize LLM Client]
    C --> D[Send Conversation to LLM]
    D --> E{Tool Call Returned?}
    E -->|Yes| F[Identify Registered Tool]
    F --> G[Execute Tool]
    G --> H[Collect Tool Result]
    H --> I[Update Conversation and Findings]
    I --> J{Step Limit Reached?}
    J -->|No| D
    J -->|Yes| K[Generate Final Report]
    E -->|No| L[Model Finished]
    L --> K
    K --> M[Save Markdown Report]
```

### Why this architecture

ReAct works on the train of thought where agents act on results from previous request such as tool calls.
As such in cases such as reconnaissance where the LLM can find revealing endpoints of authetications, CAPTCHA generation and user information. The agent can then reason to which endpoint it shall act on,

The ReAct architecture can work as shown below.

- The agent discovered application API routes through endpoint reconnaissance.
- It identified `/rest/products/search` as a useful input location and used the SQL injection testing tool.
- It inspected `/rest/captcha/` and observed that the response contained both the CAPTCHA challenge and its answer.
- It compared responses from `/rest/user/security-question` using an existing and nonexistent account email.
- It discovered that `/ftp` returned a public directory listing.


### Rejected alternatives

**Multi-agent architecture**

I rejected Multi-agent architecture because seperating the individual tasks such as reconnaissance, testing and reporting can be really complex especially with all the tools happening simultaneasly and could complicate things overall.

## 3. Prompting Strategy

### System prompt structure

My system prompt is organized around the following sections:

1. **Role and objective:** Defines the agent as an autonomous security assessment agent and establishes Juice Shop as the target.
2. **Assessment rules:** Establishes scope, accuracy, and safety restrictions.
3. **Available tools:** Explains the purpose of each registered tool and when it should be used.
4. **Assessment workflow:** Guides reconnaissance, endpoint inspection, authentication assessment, SQL injection testing, reflected HTML injection testing, CAPTCHA investigation, and JWT analysis.
5. **Autonomous decision-making:** Explains how the agent should select its next action based on previous observations.
6. **Evidence and finding accuracy:** Prevents the agent from treating unusual responses as confirmed vulnerabilities.
7. **Severity classification:** Provides consistent severity categories.
8. **Sensitive information protection:** Prevents secrets and authentication tokens from being exposed in reports.
9. **Final report requirements:** Defines the expected Markdown report structure.

### Task decomposition
With the incorporation of ReAct, the LLm can reason rather than completing a long complex plan. The ReAct application an receive a tool call results and decide to investigate further, call another tool or conclude.

### What I tried and discarded

During development, I experimented with a much longer system prompt containing detailed instructions for every assessment phase.

Although the prompt was comprehensive, I encountered an unexpected problem: Gemini sometimes refused to execute the assessment entirely. The LLM would sometimes refuses saying that the LLM can not be used for SQL injection tool calling.
I had an LLM detail the potential design even further to strictly help the LLM complete the task without triggering safeguards.

## 4. Tool Design

### Custom tools

| Tool | Purpose | Why I built it |
|---|---|---|
| `test_sql_injection_indicators` | Compares application responses to normal and controlled SQL injection test inputs. | Allows the agent to investigate suspicious input parameters using consistent comparisons. |
| `analyze_jwt_token` | Examines JWT structure, algorithm, claims, and expiration information. | Provides a specialized way to evaluate token characteristics instead of relying entirely on general LLM interpretation. |
| `probe_reflected_html_injection` | Tests whether a unique HTML marker is reflected in an application response. | Allows the agent to investigate input reflection and distinguish reflection from evidence of executable XSS. |

### Tool parameter and implementation decisions

**1. SQL injection indicator tester**

The tool accepts a target path, parameter name, and baseline value.

I chose these parameters because they allow the tool to test different application input locations without hardcoding a single Juice Shop endpoint.

The tool handles the HTTP requests and response comparisons. It examines status codes, response sizes, and database-related error indicators.

The LLM is responsible for interpreting the results and deciding whether additional investigation is justified.

**2. JWT analyzer**

The JWT analyzer accepts a token for inspection.

It examines token structure, algorithm selection, expiration claims, issuer, audience, and other relevant characteristics.

I kept token inspection separate from the agent's general reasoning because JWT parsing is a specialized task that can be handled consistently by code.

The LLM interprets the analyzer's output and determines whether the observed characteristics represent a security concern.

The assessment does not require the user to provide authentication tokens.

**3. Reflected HTML injection probe**

The tool accepts a target path and parameter name.

It sends a controlled marker and checks whether the marker appears in the returned response.

It also distinguishes raw reflection from HTML-encoded reflection.

The tool handles marker generation, HTTP interaction, and response inspection. The LLM determines whether the result suggests input reflection, HTML injection, or something that requires further verification.

During one assessment, the tool tested `/rest/products/search` and did not find its unique marker in the response.

This prevented the agent from incorrectly reporting XSS based only on the presence of a test input.

### Division of responsibilities

The custom tools perform repeatable technical operations, while the LLM handles higher-level decisions.

The tools are responsible for:

- Sending requests.
- Parsing responses.
- Comparing results.
- Extracting technical indicators.
- Returning structured observations.

The LLM is responsible for:

- Selecting relevant endpoints.
- Choosing which tool to execute.
- Interpreting observations.
- Deciding whether further investigation is needed.
- Classifying findings.
- Explaining impact and remediation.

This separation makes the agent easier to extend because new technical checks can be implemented as tools without rewriting the entire reasoning loop.

## 5. Context / Memory Management

The agent retains enough context from the previous results to provide an assessment. ReAct loop is used in this instances to keep the conversation saved and with tool results, the LLM can act on later decisions. The agent also tracks assessment information such as tool activity, collected findings, and the progress of tool execution. The initial command to run a vunerability check has stated a 20 step maximum which saves over memory. 

The system prompt tells the agent to review previous observations and avoids repeating tests.


## 6. Attack Strategy

The agent first does reconnaissance to investigate possible routes and find useful observations.

### Initial reconnaissance

The agent begins by calling `recon_endpoints` against `/`.

During testing, reconnaissance discovered application routes and API endpoints, including:

- `/api/Users`
- `/api/SecurityQuestions`
- `/api/Challenges`
- `/rest/captcha`
- `/rest/user/whoami`
- `/rest/user/security-question`
- `/rest/products/search`
- `/ftp`

These discoveries helped guide later HTTP requests.

### Prioritization
The agent prioritizes endpoints based on their apparent functionality and potential security relevance.

### Coverage versus exploration

There is a tradeoff in my application because it investigates a smaller number of fidnign more deeply instead of looking through lots of endpoints. 

## 7. Observed Failures

### 1. Gemini refused to execute the assessment

**Failure:**

Running the assessment returned an empty report where the LLM refused to do any security tool calling because it bypassed the safeguard.

**Diagnosis:**

Gemini must have concluded that this LLM call was trying to perform active penetration testing on a target which it refused.

**Fix:**

I changed and extended the system prompt to more accurately display what each tool was going to do and that the tool was authorized to attack the OWAASP Juice Shop environment because its a test target. It then proceeded to run the functions and tools.

### 2. SQL injection results were inconclusive

**Failure:**
The SQL injection tester was proving different responses for true and false conditions but showing that there was no database errors.

**Diagnosis:**
It was concluded the this failure was caused by the application search behavior rather than the SQL injection vulnerability.
The prompt was changing the database results.

**Fix:**
Changed the system prompt to distinguish between suspicious behaviour and verified vulnerabilities.

### 3. Important observations were missing from structured findings

**Failure:**
The agent discovered issues like CAPTCHA answer disclosures, security quesion diclosures and public directory listing but only vulnerabilities of SQL Injections were reported.

**Diagnosis:**

Agent discovered observations while tool calling but didnt include them in findings. 

**Fix:**

The reporting instructions from the system prompt was modified to includes these observations and take into consideration,


## 8. Limitations

Although the agent did three major tool calling on the site, this doesnt cover all the vulnerabilities that the JuiceShop has.

### Browser-based testing
One limitation is the fact that this agent mainly called tools through http requests.
The current tools primarily interact with the application through HTTP requests.
Stuff like DOM-based XSS can not be tested adequately.

### Complex multi-step challenges
The Juiceshop is extensive with all the several actions across different application to which a simple agent that works mainly throughly http requests can not detect these complex vulnerability. Other tools aside from the custom tools will be needed.

### Blind SQL injection

For the Blind SQL injection, the tool used here only comapres HTTP reponses and helps idetify indicators instead of implementing a complete SQL injection analysis that bruteforces through the site.


## 9. Citations

### External code and libraries

The project uses the dependencies and scaffold supplied with the assignment.

Relevant technologies include:

- **LiteLLM:** https://github.com/BerriAI/litellm  
  Used through the provided LLM abstraction to communicate with the selected language model.

- **HTTPX:** https://www.python-httpx.org/  
  Used for HTTP communication with the local Juice Shop application.

- **OWASP Juice Shop:** https://github.com/juice-shop/juice-shop  
  The intentionally vulnerable application used as the assessment target.

- **OWASP Web Security Testing Guide:** https://owasp.org/www-project-web-security-testing-guide/  
  Reference for general web application security testing concepts.

### AI assistance

CHATGPT was mainly used a way to help structure the project as such to develop the ReAct architecture and custom tools. It helped design and refine the system prompt till gemini responded. Helped with tool troubleshooting to see what information was being returned from tools and to see if the appropriate response was given,

### Original implementation

The agent loop, custom tool implementations, prompts, and assessment workflow were developed and tested as part of this project.


## Conclusion
For this project, I built an AI agent that can test OWASP Juice Shop for possible security problems.The agent uses the ReAct approach. This means the AI decides what to test, uses tools to perform the tests, and looks at the results before deciding what to do next.One of the main things I learned was how to divide the work between the AI and the tools. The tools handle the actual requests and checks, while the AI makes decisions and explains the results.I also ran into problems during development. Gemini sometimes refused to run the tests, some results were not clear, and the agent did not always include every finding in the final report.Overall, this project helped me understand how AI agents can be used for security testing. There is still room for improvement, but I was able to build a working agent that can explore a website, run security checks, and create an assessment report.