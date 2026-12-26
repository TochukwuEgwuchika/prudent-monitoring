Prudent Monitoring

Transaction Monitoring & Portfolio Intelligence Platform

A role-based investment monitoring and portfolio intelligence platform connecting Prudent Management, investors and investees through dedicated portals, enabling independent transaction monitoring, financial tracking, commodity intelligence and risk management.

Overview

Prudent Monitoring was developed by Tochukwu Egwuchika as a functional MVP for the Ark Capital Product Engineering Technical Assessment.

The platform digitises the independent monitoring of commercial transactions across commodities and other investment-backed activities. It enables Prudent to manage transaction records, document monitoring activities, verify reports, track capital repayments and identify emerging risks while providing investors and investees with appropriate access to their respective records.

Core Features

* Three Dedicated Portals: Prudent Management, Investor and Investee.
* Transaction Management: Create and manage investee profiles, transactions, investors, commodities and financial records.
* Independent Monitoring: Record monitoring findings, upload supporting evidence and prepare reports.
* Report Verification: Manage draft, verified and published monitoring reports.
* Portfolio Intelligence: Track deployed capital, principal repayments and outstanding investment exposure.
* Risk Management: Identify transaction deviations, generate alerts and provide mitigation recommendations.
* Commodity Intelligence: Integrate external commodity pricing services and retrieve relevant market information.
* Auditability: Maintain historical monitoring activities and traceable records.

User Portals and Access Control

The application supports three distinct user roles through a unified authentication interface.

Following successful authentication, users are automatically redirected to their designated portal based on their assigned role. This is an intentional design decision to ensure seamless authentication, fluid navigation and dynamic role-based access.

Portal	Responsibilities
Prudent Management	Transaction creation, independent monitoring, evidence verification, report publication and risk management.
Investor	Portfolio oversight, transaction monitoring, repayment tracking, market intelligence and risk visibility.
Investee	Access to business-owned transaction records, monitoring reports, financial obligations and recommendations.

Access restrictions ensure that:

* Investors can only access transactions associated with their investments.
* Investees can only access records belonging to their businesses.
* Prudent retains responsibility for independent monitoring and verification.
* Investee permissions cannot unilaterally override an investor’s authorised contractual access.

Technology Stack

* Backend: PHP
* Database: SQLite
* Frontend: HTML, CSS and JavaScript
* Authentication: PHP Sessions and Password Hashing
* Market Data: Alpha Vantage API and MetalCharts API
* Data Handling: PHP cURL and JSON
* Security: Role-based access control, protected routes, CSRF protection and input validation.

External API Integrations

The platform integrates external commodity market data services to support investment monitoring and market intelligence.

1. Alpha Vantage

Used for accessing financial market data and relevant commodity pricing information.

Documentation: https://www.alphavantage.co/documentation/

2. MetalCharts

Used for retrieving metals and commodity pricing information.

API Endpoint:

https://api.metalcharts.org/v1/prices

Integration Approach

* Retrieve relevant market prices from external providers.
* Associate available commodity prices with monitored transactions.
* Display applicable currencies and measurement units.
* Record data sources and retrieval timestamps.
* Handle unavailable market data appropriately.
* Clearly distinguish simulated data from externally retrieved market prices.

API credentials should be configured through environment variables rather than hardcoded into the application.

Architecture and Engineering Decisions

Single-File MVP with Modular Architecture

The application is currently delivered through a single index.php entry point. However, the implementation is organised around logically separated functional components, including:

* Database management.
* Authentication and authorisation.
* Transaction management.
* Portfolio calculations.
* Monitoring and reporting.
* Risk identification.
* External API integrations.
* User interface and presentation.

This approach was an intentional engineering trade-off under a compressed assessment timeline.

Why a Single PHP File?

During development, my available Cursor usage credits were exhausted before the assessment deadline, with the next reset falling outside the submission window.

Rather than allowing this constraint to delay delivery, I improvised with an alternative AI-assisted development workflow using DeepSeek.

The objective was to maintain development momentum, deliver a functional application and demonstrate resourcefulness without abandoning sound architectural principles.

Future Laravel Architecture

Although currently delivered as a single PHP entry point, the application is structured with logical boundaries that support progressive extraction into a full Laravel project.

The intended architecture can separate responsibilities into:

* Models and database migrations.
* Controllers and API endpoints.
* Middleware and authorisation policies.
* Reusable services and business logic.
* Dedicated reporting and integration modules.

This provides a foundation for RESTful API development, mobile application integration and future scalability.

Database Choice

SQLite was selected to minimise infrastructure requirements and support lightweight, cost-effective hosting for the MVP.

The relational data model provides a foundation for migration to MySQL or PostgreSQL as infrastructure and deployment requirements evolve.

Running Locally

Requirements

* PHP 8.0 or later.
* PDO SQLite extension.
* PHP cURL extension.
* PHP Fileinfo extension.

Installation

1. Clone the repository:
    git clone <repository-url>
2. Navigate into the project directory:
    cd <repository-directory>
3. Start the PHP development server:
    php -S localhost:8000
4. Open the application:
    http://localhost:8000

Ensure the application has the necessary permissions to create and write to its SQLite database and upload directories.

Configure the required API credentials in the hosting environment before enabling live market data integrations.

Demo Accounts

The following fictional accounts are provided for functional testing.

Role	Account
Prudent Management	prudent@prudentmonitoring.test
Investor A	investor.a@example.test
Investor B	investor.b@example.test
Investee (Alpha Commodities)	alpha@example.test

Passwords are provided separately with the assessment submission.

AI-Assisted Development

DeepSeek was used as an AI-assisted development tool to support implementation, problem-solving and rapid product delivery.

AI-assisted development was complemented by independent technical decisions, architectural trade-offs and practical improvisation to meet the assessment timeline.

Future Improvements

* Progressive migration into a full Laravel application.
* RESTful API development for mobile and third-party integrations.
* Database migration to PostgreSQL or MySQL.
* Expanded commodity pricing and market intelligence coverage.
* Automated monitoring notifications and background processing.
* Expanded automated testing and production monitoring.
* Improved reporting and analytical capabilities.

Disclaimer

This application is an assessment MVP developed using fictional business and investment data.

Simulated commodity benchmarks, where provided, are clearly distinguished from externally sourced market data. External market prices should not be interpreted as investment advice or guaranteed transaction valuations.

⸻

Developed by Egwuchika Tochukwu for the Ark Capital Product Engineering Technical Assessment.
