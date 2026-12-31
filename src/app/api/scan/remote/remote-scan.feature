Feature: Remote scan (Cloud endpoint)
  As a security engineer
  I want to submit package manifests to POST /api/scan/remote
  So that I get an engine-level verdict with findings, risk, and confidence

  Background:
    Given an authorized caller
    And a plan with the remote_scan capability
    And a valid npm package.json manifest

  Scenario: Malicious manifest is scanned successfully
    Given a manifest with a malicious postinstall script
    When I POST { "format": "npm", "manifest": "<package.json>" }
    Then the response is 200
    And the body has status "complete"
    And the body has verdict "MALICIOUS"
    And the body contains a risk score and confidence
    And usage is incremented exactly once

  Scenario: Benign manifest yields KNOWN_SAFE with no findings
    Given a manifest with only safe lifecycle scripts
    When I POST { "format": "npm", "manifest": "<package.json>" }
    Then the response is 200
    And the body has verdict "KNOWN_SAFE"
    And the findings array is empty

  Scenario: No caller credential
    Given no session and no bearer token
    When I POST a valid scan request
    Then the response is 401
    And the body is { "error": "Invalid or expired API token." }

  Scenario: Invalid bearer token
    Given a bearer token that does not exist
    When I POST a valid scan request
    Then the response is 401
    And the body is { "error": "Invalid or expired API token." }

  Scenario: Plan without remote scanning
    Given a plan without the remote_scan capability
    And the monthly quota is exhausted
    When I POST a valid scan request
    Then the response is 403
    And the body is { "error": "Your plan does not include remote scanning." }
    And no quota error is returned (the license gate runs first)

  Scenario: Monthly quota exhausted
    Given a paid plan
    And the monthly API quota is exhausted
    When I POST a valid scan request
    Then the response is 429
    And the body is { "error": "Monthly API quota exhausted." }

  Scenario: Rate limit exceeded
    Given a paid plan
    And 10 scans were already completed in the last minute
    When I POST an 11th scan request
    Then the response is 429
    And the body is { "error": "Rate limit exceeded. Retry shortly." }
    And the Retry-After header is "60"

  Scenario: Manifest too large
    Given a manifest larger than 256KB
    When I POST a scan request
    Then the response is 413
    And the body includes "Manifest too large." with a limitBytes of 262144

  Scenario: Malformed JSON body
    Given a request body that is not valid JSON
    When I POST a scan request
    Then the response is 400
    And the body is { "error": "Invalid request body." }

  Scenario: Missing manifest
    Given a body with format "npm" but no manifest
    When I POST a scan request
    Then the response is 400
    And the body is { "error": "Manifest is required." }

  Scenario: Unsupported format
    Given a manifest with format "yarn"
    When I POST a scan request
    Then the response is 400
    And the body is { "error": "Unsupported format 'yarn'. Supported: ['npm']." }

  Scenario: Scan engine busy
    Given the scan queue is at capacity
    When I POST a valid scan request
    Then the response is 503
    And the body is { "error": "Scan engine is busy. Retry shortly." }

  Scenario: Engine failure
    Given the engine throws while scanning
    When I POST a valid scan request
    Then the response is 500
    And the body is { "error": "Scan failed." }
    And a telemetry failure record is stored
