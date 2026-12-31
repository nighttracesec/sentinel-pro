Feature: Intelligence contribution (Cloud endpoint)
  As a security engineer
  I want to submit my local analysis verdicts to POST /api/intelligence/contribute
  So that the Cloud's collective knowledge base learns from every scanner

  Background:
    Given an authorized caller
    And a plan with the contribute capability
    And a valid manifest with a matching contentId and evidence manifestHash

  Scenario: A new content identity gets its first analysis
    Given no existing record for the content identity
    When I POST a valid contribution
    Then the response is 200
    And the body has applied "true"
    And the body has state "MALICIOUS" and previousState "UNKNOWN"
    And the body has verified "false"
    And the body does not echo the manifest or evidence
    And usage is incremented exactly once

  Scenario: A stronger verdict upgrades an existing record
    Given an existing SUSPICIOUS record for the content identity
    When I POST a MALICIOUS contribution for the same identity
    Then the response is 200
    And the body has applied "true" and state "MALICIOUS"
    And the body has previousState "SUSPICIOUS"
    And usage is incremented exactly once

  Scenario: A weaker verdict is a rejected downgrade
    Given an existing MALICIOUS record for the content identity
    When I POST a KNOWN_SAFE contribution for the same identity
    Then the response is 200
    And the body has applied "false"
    And the body has reason "downgrade-rejected"
    And the existing record still shows MALICIOUS
    And usage is not incremented

  Scenario: No caller credential
    Given no session and no bearer token
    When I POST a valid contribution
    Then the response is 401
    And the body is { "error": "Invalid or expired API token." }

  Scenario: Plan without intelligence contribution
    Given a plan without the contribute capability
    And the monthly quota is exhausted
    When I POST a valid contribution
    Then the response is 403
    And the body is { "error": "Your plan does not include intelligence contribution." }
    And no quota error is returned (the license gate runs first)

  Scenario: Monthly quota exhausted
    Given a paid plan
    And the monthly API quota is exhausted
    When I POST a valid contribution
    Then the response is 429
    And the body is { "error": "Monthly API quota exhausted." }

  Scenario: Rate limit exceeded
    Given a paid plan
    And 10 contributions were already accepted in the last minute
    When I POST an 11th contribution
    Then the response is 429
    And the body is { "error": "Rate limit exceeded. Retry shortly." }
    And the Retry-After header is "60"

  Scenario: Malformed contentId
    Given a contribution whose contentId is not a valid content identity
    When I POST that contribution
    Then the response is 400
    And the body is { "error": "Malformed contentId." }

  Scenario: contentId does not match the manifest
    Given a contribution whose contentId was derived from a different manifest
    When I POST that contribution
    Then the response is 400
    And the body is { "error": "contentId does not match manifest." }

  Scenario: manifestHash does not match the evidence
    Given a contribution whose evidence manifestHash does not hash the alerts and deltas
    When I POST that contribution
    Then the response is 400
    And the body is { "error": "manifestHash does not match evidence." }

  Scenario: Manifest too large
    Given a contribution with a manifest larger than 256KB
    When I POST that contribution
    Then the response is 413
    And the body is { "error": "Manifest too large." }

  Scenario: Content-intel disabled on the server
    Given content-intel is disabled on this server
    When I POST a valid contribution
    Then the response is 503
    And the body is { "error": "Content-intel is disabled on this server." }

  Scenario: A contributed verdict is never served as a usable hit
    Given a MALICIOUS contribution was applied for a content identity
    When another caller queries that identity
    Then the query returns found "true"
    And the query returns usable "false"
