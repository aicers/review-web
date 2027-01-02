# Changelog

This file documents recent notable changes to this project. The format of this
file is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and
this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.101.0](https://github.com/aicers/review-web/compare/0.100.0...0.101.0) - 2027-01-02

### Added

- add a query for the stored training sample of a clustering model ([#1633](https://github.com/aicers/review-web/pull/1633))
- [**breaking**] expose cluster metadata, outlier addresses and search filters ([#1629](https://github.com/aicers/review-web/pull/1629))
- [**breaking**] refuse changes during restore confirmation mode ([#1626](https://github.com/aicers/review-web/pull/1626))
- [**breaking**] return ReverseConnection detections in GraphQL ([#1625](https://github.com/aicers/review-web/pull/1625))

### Fixed

- let a customer's deletion finish when a restored node moved to another customer ([#1634](https://github.com/aicers/review-web/pull/1634))
- respect restored sensor moves in customer access and deletion ([#1627](https://github.com/aicers/review-web/pull/1627))

### Other

- clarify radius limits in FarOutlier and WindowClusterNovelty details ([#1632](https://github.com/aicers/review-web/pull/1632))

## [0.100.0](https://github.com/aicers/review-web/compare/0.99.0...0.100.0) - 2026-12-31

### Added

- [**breaking**] add site_wide to ARP/DHCP mismatch and rogue DHCP server settings on apply ([#1617](https://github.com/aicers/review-web/pull/1617))
- [**breaking**] return rule likeness with detections and clusters and accept its engine switch ([#1616](https://github.com/aicers/review-web/pull/1616))

## [0.99.0](https://github.com/aicers/review-web/compare/0.98.0...0.99.0) - 2026-12-30

### Added

- [**breaking**] expose installation backup state and alerts ([#1614](https://github.com/aicers/review-web/pull/1614))

## [0.98.0](https://github.com/aicers/review-web/compare/0.97.0...0.98.0) - 2026-12-30

### Added

- [**breaking**] accept YARA-Forge rules and return detections and scan status ([#1605](https://github.com/aicers/review-web/pull/1605))

## [0.97.0](https://github.com/aicers/review-web/compare/0.96.0...0.97.0) - 2026-12-30

### Added

- [**breaking**] return SMB file detections and remote administration evidence in GraphQL ([#1607](https://github.com/aicers/review-web/pull/1607))
- [**breaking**] return account attack and IPv6 spoofing detections in GraphQL ([#1606](https://github.com/aicers/review-web/pull/1606))
- add an API for health alerts, their thresholds, watched channels and pauses, and remove unused hosts ([#1600](https://github.com/aicers/review-web/pull/1600))
- [**breaking**] accept Snort Community rules and return their detections ([#1602](https://github.com/aicers/review-web/pull/1602))

## [0.96.0](https://github.com/aicers/review-web/compare/0.95.0...0.96.0) - 2026-12-29

### Added

- add GraphQL operations for sensor packet extractions ([#1598](https://github.com/aicers/review-web/pull/1598))
- [**breaking**] return periodic connection, outbound transfer and remote administration detections in GraphQL ([#1595](https://github.com/aicers/review-web/pull/1595))

## [0.95.0](https://github.com/aicers/review-web/compare/0.94.0...0.95.0) - 2026-12-28

### Added

- [**breaking**] return an engine's dropped records and partial script content ([#1596](https://github.com/aicers/review-web/pull/1596))
- [**breaking**] return logon detections and replace the Kerberoasting service sample ([#1591](https://github.com/aicers/review-web/pull/1591))
- return why a detector skipped a detection model in GraphQL ([#1588](https://github.com/aicers/review-web/pull/1588))

### Fixed

- correct sensor hour ownership and include newly stored hours ([#1592](https://github.com/aicers/review-web/pull/1592))

### Other

- cover health queries and customer sensor data deletion ([#1593](https://github.com/aicers/review-web/pull/1593))

## [0.94.0](https://github.com/aicers/review-web/compare/0.93.0...0.94.0) - 2026-12-28

### Added

- [**breaking**] add stored health and live state APIs ([#1585](https://github.com/aicers/review-web/pull/1585))
- [**breaking**] return emerging pattern detections in GraphQL ([#1583](https://github.com/aicers/review-web/pull/1583))

### Other

- cover discarding signature versions still converting ([#1584](https://github.com/aicers/review-web/pull/1584))

## [0.93.0](https://github.com/aicers/review-web/compare/0.92.0...0.93.0) - 2026-12-27

### Added

- [**breaking**] expose the DAI check for silent devices in GraphQL ([#1581](https://github.com/aicers/review-web/pull/1581))
- add detection scenarios and manual indicators to the GraphQL API ([#1568](https://github.com/aicers/review-web/pull/1568))
- [**breaking**] return refused FTP login counts in GraphQL ([#1572](https://github.com/aicers/review-web/pull/1572))
- *(dai)* return slots with observations left out ([#1562](https://github.com/aicers/review-web/pull/1562))
- [**breaking**] expose and filter macOS endpoint raw event bodies in GraphQL ([#1563](https://github.com/aicers/review-web/pull/1563))

### Other

- cover the manual indicator list in both states ([#1580](https://github.com/aicers/review-web/pull/1580))

## [0.92.0](https://github.com/aicers/review-web/compare/0.91.0...0.92.0) - 2026-12-27

### Added

- [**breaking**] support customer network time-series policies ([#1557](https://github.com/aicers/review-web/pull/1557))
- [**breaking**] expose IPv6 neighbor discovery, networks without evidence, sensor receipts and advertised ranges in DAI ([#1556](https://github.com/aicers/review-web/pull/1556))

### Fixed

- restore customer data deletion stop reasons and log store read failures once ([#1567](https://github.com/aicers/review-web/pull/1567))
- find event filter channels of every customer for a System Administrator ([#1570](https://github.com/aicers/review-web/pull/1570))
- write the store out before a backup and log why one failed ([#1565](https://github.com/aicers/review-web/pull/1565))
- [**breaking**] return fixed text for store failures and codes for taken, empty, changed and missing entries ([#1555](https://github.com/aicers/review-web/pull/1555))

### Other

- tell of the receipts of a sensor that comes back ([#1559](https://github.com/aicers/review-web/pull/1559))

## [0.91.0](https://github.com/aicers/review-web/compare/0.90.0...0.91.0) - 2026-12-26

### Added

- [**breaking**] expose channel sites, policy sites and site-aware resolution ([#1553](https://github.com/aicers/review-web/pull/1553))
- [**breaking**] return device history with time-series detections ([#1545](https://github.com/aicers/review-web/pull/1545))

### Other

- cover edited, empty and removed channels for limited callers ([#1547](https://github.com/aicers/review-web/pull/1547))
- name the roles that can use `packetHolds` and `packetStorageStatuses` ([#1544](https://github.com/aicers/review-web/pull/1544))

## [0.90.0](https://github.com/aicers/review-web/compare/0.89.0...0.90.0) - 2026-12-26

### Added

- filter detection events by destination port, protocol, VLAN and channel, and list detections by session ([#1530](https://github.com/aicers/review-web/pull/1530))
- add a packetStorageStatuses query that returns which packets each sensor still stores, its disk use, held bytes and unfinished extractions ([#1538](https://github.com/aicers/review-web/pull/1538))
- list customer sensor history with ownership periods and filter detections by sensor name ([#1541](https://github.com/aicers/review-web/pull/1541))

### Fixed

- [**breaking**] limit truncation sums and configuration revisions to the customer they were stored for, and delete a customer's truncation sums and exclusion reports with its data ([#1540](https://github.com/aicers/review-web/pull/1540))
- [**breaking**] delete sensor records by customer ownership periods ([#1535](https://github.com/aicers/review-web/pull/1535))

### Other

- name every hostname a customer deletion holds, and when a sensor has no times ([#1542](https://github.com/aicers/review-web/pull/1542))
- cover min_cluster_size in custom multidimension training definitions ([#1534](https://github.com/aicers/review-web/pull/1534))

## [0.89.0](https://github.com/aicers/review-web/compare/0.88.0...0.89.0) - 2026-12-26

### Added

- show each customer the detection events stored for it, and select events by customer ([#1529](https://github.com/aicers/review-web/pull/1529))
- tell in the GraphQL API when a device answer, binding, or MAC address rests on an adapter that several computers share ([#1533](https://github.com/aicers/review-web/pull/1533))
- [**breaking**] return the part number of FTP and NFS events and the counts of entries left out of DCE/RPC, LDAP, MQTT and HTTP events ([#1531](https://github.com/aicers/review-web/pull/1531))

### Fixed

- return both customerNumbers fields from one moment, and no longer fail the query on an unreadable agent or external service ([#1532](https://github.com/aicers/review-web/pull/1532))

### Other

- cover the largest count of omitted DCE/RPC requests ([#1537](https://github.com/aicers/review-web/pull/1537))

## [0.88.0](https://github.com/aicers/review-web/compare/0.87.0...0.88.0) - 2026-12-26

### Added

- [**breaking**] hold packets on sensors, set per channel whether every packet is stored, return each sensor's role, and delete a customer's holds with its data ([#1526](https://github.com/aicers/review-web/pull/1526))
- [**breaking**] remove triage responses, event tags, and the tag and remark filters of ranked outliers from the GraphQL API ([#1523](https://github.com/aicers/review-web/pull/1523))
- add a customerNumbers query that returns the highest customer number in use and the customers that hold data ([#1520](https://github.com/aicers/review-web/pull/1520))
- list, add, change and remove a customer's capture channels, which name the points where its traffic is captured ([#1521](https://github.com/aicers/review-web/pull/1521))
- *(event)* find events by eight more network fields with keywords, so that existing conditions can select more ([#1513](https://github.com/aicers/review-web/pull/1513))

### Fixed

- delete every detection event of a customer with its data, including those without a sensor ([#1524](https://github.com/aicers/review-web/pull/1524))
- refuse a training window or detector start that reaches into time when a sensor belonged to another customer ([#1528](https://github.com/aicers/review-web/pull/1528))
- replace the server certificate without cutting off requests or stopping the server when a reload fails ([#1519](https://github.com/aicers/review-web/pull/1519))
- limit traffic filter rules to the caller's customers and clear them when a node changes customer or hostname or is removed ([#1510](https://github.com/aicers/review-web/pull/1510))

## [0.87.0](https://github.com/aicers/review-web/compare/0.86.0...0.87.0) - 2026-12-25

### Added

- *(event)* [**breaking**] return capture origins and new network fields, and delete a customer's channels with its data ([#1509](https://github.com/aicers/review-web/pull/1509))
- *(dai)* [**breaking**] expose the privileged group check, new services covered by detections and host evidence of unregistered ranges ([#1508](https://github.com/aicers/review-web/pull/1508))
- *(dai)* [**breaking**] resolve endpoint ids to devices and list logged-on accounts first in resolve answers ([#1494](https://github.com/aicers/review-web/pull/1494))
- *(dai)* expose a device's endpoints, host details, installed software and open ports ([#1481](https://github.com/aicers/review-web/pull/1481))
- *(dai)* [**breaking**] expose logon sessions, account privilege and account changes ([#1482](https://github.com/aicers/review-web/pull/1482))
- *(dai)* [**breaking**] expose host observation settings, the network-to-site table, host collection health and domain controllers ([#1474](https://github.com/aicers/review-web/pull/1474))
- *(event)* [**breaking**] apply keywords, hostnames and userNames in the event filter, and refuse userIds, userDepartments, os and devices ([#1472](https://github.com/aicers/review-web/pull/1472))

### Fixed

- answer an internal store error with one fixed text and log its cause ([#1490](https://github.com/aicers/review-web/pull/1490))

### Other

- *(dai)* cover an account with both sources in host answers ([#1506](https://github.com/aicers/review-web/pull/1506))
- *(dai)* correct which host tables count toward software versions and administrators in the schema ([#1493](https://github.com/aicers/review-web/pull/1493))
- satisfy the Clippy lints of Rust 1.101.0 ([#1479](https://github.com/aicers/review-web/pull/1479))
- update shared instruction blocks to 0.7.4 ([#1473](https://github.com/aicers/review-web/pull/1473))
- *(dai)* check that a device in a conflict lists every current address ([#1468](https://github.com/aicers/review-web/pull/1468))

## [0.86.0](https://github.com/aicers/review-web/compare/0.85.0...0.86.0) - 2026-12-23

### Added

- *(dai)* expose duplicate device candidates with dismissal, the history retention period, criticality and checks in resolve answers, device names in search, and earlier owners of identifiers ([#1465](https://github.com/aicers/review-web/pull/1465))
- *(dai)* [**breaking**] expose device changes, identifier conflicts and name lookups ([#1462](https://github.com/aicers/review-web/pull/1462))

### Other

- *(dai)* state which devices ENDPOINT_MISSING judges and that a check turned off and on again shows its earlier matches ([#1464](https://github.com/aicers/review-web/pull/1464))

## [0.85.0](https://github.com/aicers/review-web/compare/0.84.0...0.85.0) - 2026-12-23

### Added

- *(dai)* [**breaking**] expose device checks with their settings and matches, and per-site coverage with its alert threshold ([#1461](https://github.com/aicers/review-web/pull/1461))
- *(dai)* [**breaking**] expose device tags, owners and criticality with edits, filters, import columns and merge choices ([#1459](https://github.com/aicers/review-web/pull/1459))

## [0.84.0](https://github.com/aicers/review-web/compare/0.83.1...0.84.0) - 2026-12-22

### Other

- *(deps)* [**breaking**] update review-database to 0.96.0 to read only format 2 classification packs ([#1457](https://github.com/aicers/review-web/pull/1457))

## [0.83.1](https://github.com/aicers/review-web/compare/0.83.0...0.83.1) - 2026-12-22

### Other

- *(deps)* update review-database to 0.95.1 ([#1449](https://github.com/aicers/review-web/pull/1449))

## [0.83.0](https://github.com/aicers/review-web/compare/0.82.0...0.83.0) - 2026-12-22

### Added

- *(dai)* [**breaking**] expose unknown fingerprints, shared-IP candidates and owners ([#1440](https://github.com/aicers/review-web/pull/1440))

### Other

- *(dai)* check current shared-IP memos in site-removal refusals ([#1439](https://github.com/aicers/review-web/pull/1439))

## [0.82.0](https://github.com/aicers/review-web/compare/0.81.0...0.82.0) - 2026-12-22

### Added

- *(dai)* expose resolve details, shared IPs and cap counts ([#1437](https://github.com/aicers/review-web/pull/1437))
- *(dai)* expose accounts, machine account marks and NetBIOS mappings ([#1431](https://github.com/aicers/review-web/pull/1431))
- expose device classification, overrides and software products in GraphQL ([#1430](https://github.com/aicers/review-web/pull/1430))
- [**breaking**] add DAI classification pack uploads and GraphQL management ([#1429](https://github.com/aicers/review-web/pull/1429))
- *(dai)* [**breaking**] expose observation settings and device attributes ([#1427](https://github.com/aicers/review-web/pull/1427))

### Other

- add the token signing settings section to AGENTS.md ([#1436](https://github.com/aicers/review-web/pull/1436))
- *(dai)* verify privacy of malformed logon cursor refusals ([#1433](https://github.com/aicers/review-web/pull/1433))

## [0.81.0](https://github.com/aicers/review-web/compare/0.80.1...0.81.0) - 2026-12-20

### Added

- [**breaking**] validate Hog time-series policy selections and expose the time-series detection details ([#1426](https://github.com/aicers/review-web/pull/1426))
- [**breaking**] expose endpoint verdicts, SHA-256 indicators, endpoint rules and customer rule packs ([#1423](https://github.com/aicers/review-web/pull/1423))

## [0.80.1](https://github.com/aicers/review-web/compare/0.80.0...0.80.1) - 2026-12-16

### Added

- serve the dns_query, conn_shape and http_request clustering model types ([#1411](https://github.com/aicers/review-web/pull/1411))

## [0.80.0](https://github.com/aicers/review-web/compare/0.79.1...0.80.0) - 2026-12-16

### Added

- [**breaking**] expose raw-event clustering models, their details and the tls_sni, http_user_agent and http_url_profile types ([#1410](https://github.com/aicers/review-web/pull/1410))
- [**breaking**] relay remote shell sessions and expose stored shell close statements ([#1409](https://github.com/aicers/review-web/pull/1409))

### Other

- make captured log tests deterministic ([#1405](https://github.com/aicers/review-web/pull/1405))

## [0.79.1](https://github.com/aicers/review-web/compare/0.79.0...0.79.1) - 2026-12-14

### Other

- *(deps)* move review-database to 0.85.2 ([#1402](https://github.com/aicers/review-web/pull/1402))

## [0.79.0](https://github.com/aicers/review-web/compare/0.78.0...0.79.0) - 2026-12-11

### Added

- [**breaking**] add managed-config install and apply APIs ([#1396](https://github.com/aicers/review-web/pull/1396))

### Other

- *(deps)* move review-database to 0.85.1 ([#1400](https://github.com/aicers/review-web/pull/1400))
- split customer deletion stages and extract node models and tests ([#1379](https://github.com/aicers/review-web/pull/1379))

## [0.78.0](https://github.com/aicers/review-web/compare/0.77.0...0.78.0) - 2026-12-10

### Added

- [**breaking**] add Siro and flared service kinds, node platform and endpoints ([#1392](https://github.com/aicers/review-web/pull/1392))

## [0.77.0](https://github.com/aicers/review-web/compare/0.76.0...0.77.0) - 2026-12-10

### Added

- [**breaking**] expose host record detection models, host state events and truncation origins ([#1388](https://github.com/aicers/review-web/pull/1388))
- *(auth)* verify context JWTs with ML-DSA client keys ([#1380](https://github.com/aicers/review-web/pull/1380))

### Other

- update shared instruction blocks to 0.7.0 ([#1378](https://github.com/aicers/review-web/pull/1378))
- *(graphql)* share context and extension construction between served and test schemas ([#1369](https://github.com/aicers/review-web/pull/1369))
- *(test)* unify AgentManager test stubs ([#1373](https://github.com/aicers/review-web/pull/1373))

## [0.76.0](https://github.com/aicers/review-web/compare/0.75.0...0.76.0) - 2026-12-07

### Added

- [**breaking**] add indicator list upload, management and status to the API ([#1376](https://github.com/aicers/review-web/pull/1376))

## [0.75.0](https://github.com/aicers/review-web/compare/0.74.1...0.75.0) - 2026-12-07

### Added

- [**breaking**] expose structured DNS sections, flags and EDNS in DnsBody ([#1374](https://github.com/aicers/review-web/pull/1374))

## [0.74.1](https://github.com/aicers/review-web/compare/0.74.0...0.74.1) - 2026-12-06

### Added

- add sensor resolution, site and device names, aliases and batch device lookups ([#1367](https://github.com/aicers/review-web/pull/1367))

## [0.74.0](https://github.com/aicers/review-web/compare/0.73.1...0.74.0) - 2026-12-06

### Added

- *(signature)* [**breaking**] validate and commit signature mutations atomically ([#1358](https://github.com/aicers/review-web/pull/1358))

### Other

- *(deps)* raise review-database for the WindowOutlier pcap_sessions value ([#1365](https://github.com/aicers/review-web/pull/1365))
- *(graphql)* share install-state resolution across row types ([#1362](https://github.com/aicers/review-web/pull/1362))
- *(graphql)* unify filtered and unfiltered edge pagination ([#1346](https://github.com/aicers/review-web/pull/1346))

## [0.73.1](https://github.com/aicers/review-web/compare/0.73.0...0.73.1) - 2026-12-05

### Added

- add GraphQL host addresses and hosts-block distribution ([#1360](https://github.com/aicers/review-web/pull/1360))

## [0.73.0](https://github.com/aicers/review-web/compare/0.72.2...0.73.0) - 2026-12-03

### Added

- [**breaking**] replace legacy subscriptions with detection arrival notifications ([#1354](https://github.com/aicers/review-web/pull/1354))

## [0.72.2](https://github.com/aicers/review-web/compare/0.72.1...0.72.2) - 2026-12-03

### Added

- add endpoint lookup by IP and delete IP history with customer data ([#1349](https://github.com/aicers/review-web/pull/1349))

### Other

- *(deps)* move review-database to 0.79.1 ([#1353](https://github.com/aicers/review-web/pull/1353))

## [0.72.1](https://github.com/aicers/review-web/compare/0.72.0...0.72.1) - 2026-12-03

### Added

- expose Sysmon 4/16/255, AMSI and ETW raw event bodies in GraphQL ([#1347](https://github.com/aicers/review-web/pull/1347))

### Other

- update shared instruction blocks to 0.6.6 ([#1340](https://github.com/aicers/review-web/pull/1340))

## [0.72.0](https://github.com/aicers/review-web/compare/0.71.0...0.72.0) - 2026-11-29

### Added

- [**breaking**] expose ARP bodies and ARP/DHCP security model details in GraphQL ([#1337](https://github.com/aicers/review-web/pull/1337))

## [0.71.0](https://github.com/aicers/review-web/compare/0.70.0...0.71.0) - 2026-11-28

### Other

- *(deps)* [**breaking**] move review-protocol to 0.37.0 and review-database to 0.76.0 ([#1333](https://github.com/aicers/review-web/pull/1333))

## [0.70.0](https://github.com/aicers/review-web/compare/0.69.1...0.70.0) - 2026-11-28

### Added

- [**breaking**] remove eventListWithTriage and its dedicated inputs ([#1328](https://github.com/aicers/review-web/pull/1328))

### Other

- *(dependabot)* exclude git-tag dependencies from the cooldown ([#1331](https://github.com/aicers/review-web/pull/1331))

## [0.69.1](https://github.com/aicers/review-web/compare/0.69.0...0.69.1) - 2026-11-27

### Added

- add host clustering validation and GraphQL reports ([#1326](https://github.com/aicers/review-web/pull/1326))

## [0.69.0](https://github.com/aicers/review-web/compare/0.68.0...0.69.0) - 2026-11-27

### Added

- [**breaking**] expose DAI active queries and gate packet sends ([#1320](https://github.com/aicers/review-web/pull/1320))

### Fixed

- list the default site exactly once in daiActiveQuerySites ([#1322](https://github.com/aicers/review-web/pull/1322))

## [0.68.0](https://github.com/aicers/review-web/compare/0.67.0...0.68.0) - 2026-11-27

### Added

- [**breaking**] add signature source uploads, GraphQL API and detection details ([#1318](https://github.com/aicers/review-web/pull/1318))

## [0.67.0](https://github.com/aicers/review-web/compare/0.66.0...0.67.0) - 2026-11-26

### Other

- *(deps)* [**breaking**] move review-database to 0.72.0 and refuse backups of earlier builds ([#1314](https://github.com/aicers/review-web/pull/1314))

## [0.66.0](https://github.com/aicers/review-web/compare/0.65.0...0.66.0) - 2026-11-26

### Added

- delete a customer's Clumit Endpoint detection events with its customer data ([#1312](https://github.com/aicers/review-web/pull/1312))
- [**breaking**] show Clumit Endpoint detection events in GraphQL and scope them to the endpoint's customer ([#1308](https://github.com/aicers/review-web/pull/1308))

### Other

- cover arrival reads for callers scoped to both customers ([#1311](https://github.com/aicers/review-web/pull/1311))

## [0.65.0](https://github.com/aicers/review-web/compare/0.64.0...0.65.0) - 2026-11-26

### Added

- [**breaking**] delete a customer's Clumit Endpoint data with its customer data and refuse deletion while its endpoints are active ([#1304](https://github.com/aicers/review-web/pull/1304))

## [0.64.0](https://github.com/aicers/review-web/compare/0.63.0...0.64.0) - 2026-11-26

### Added

- add queries for detection events in arrival order and the oldest detection time ([#1303](https://github.com/aicers/review-web/pull/1303))
- add read queries for Clumit Endpoint enrollment attempts, endpoints, active-list status, document results, commands, events, telemetry entries, trust root adoption and unenroll requests ([#1302](https://github.com/aicers/review-web/pull/1302))
- add device identification settings, sites, resolve, devices and range candidates to GraphQL, with error codes for policies spanning sites ([#1298](https://github.com/aicers/review-web/pull/1298))
- [**breaking**] rename the network allowlist and blocklist to exclusion list and watchlist and add exclusion counts per engine ([#1300](https://github.com/aicers/review-web/pull/1300))

### Fixed

- *(deps)* [**breaking**] move review-protocol to 0.34.0 ([#1299](https://github.com/aicers/review-web/pull/1299))

## [0.63.0](https://github.com/aicers/review-web/compare/0.62.0...0.63.0) - 2026-11-26

### Added

- [**breaking**] add System Administrator mutations for registering and managing Clumit Endpoint trust, documents, enrollments and commands ([#1296](https://github.com/aicers/review-web/pull/1296))
- [**breaking**] rename the event-frequency period and template time intervals to slot sizes ([#1297](https://github.com/aicers/review-web/pull/1297))
- [**breaking**] check time-series training definitions and detector sources by time-series type and expose the cluster count at training ([#1294](https://github.com/aicers/review-web/pull/1294))
- delete a customer's device identification data in customer data deletion ([#1293](https://github.com/aicers/review-web/pull/1293))
- send hog only the customer's internal networks, without extranet ([#1292](https://github.com/aicers/review-web/pull/1292))
- [**breaking**] replace sampling policies with time-series generation policies over sensor bundles and catalog types ([#1290](https://github.com/aicers/review-web/pull/1290))

## [0.62.0](https://github.com/aicers/review-web/compare/0.61.0...0.62.0) - 2026-11-23

### Added

- [**breaking**] check engine detection model settings by clustering model type and expose the stamped type on detection events ([#1270](https://github.com/aicers/review-web/pull/1270))
- [**breaking**] check training definitions by clustering model type and expose the catalog ([#1268](https://github.com/aicers/review-web/pull/1268))

## [0.61.0](https://github.com/aicers/review-web/compare/0.60.1...0.61.0) - 2026-11-23

### Added

- expose detection model properties and config revisions ([#1267](https://github.com/aicers/review-web/pull/1267))
- [**breaking**] pass allowlist and blocklist items to the agent manager ([#1266](https://github.com/aicers/review-web/pull/1266))
- [**breaking**] rebuild the detection event GraphQL on the detection event contract ([#1265](https://github.com/aicers/review-web/pull/1265))

### Other

- update shared instruction blocks to 0.6.4 ([#1260](https://github.com/aicers/review-web/pull/1260))

## [0.60.1](https://github.com/aicers/review-web/compare/0.60.0...0.60.1) - 2026-11-22

### Other

- *(deps)* update jsonwebtoken requirement from 11 to 12 ([#1246](https://github.com/aicers/review-web/pull/1246))

## [0.60.0](https://github.com/aicers/review-web/compare/0.59.0...0.60.0) - 2026-11-22

### Changed

- **Breaking change:** The GraphQL schema drops `NaiveDateTime`. Every field
  and argument that used it is now `DateTime`: `Cluster.lastModificationTime`,
  `TimeCount.time` and `Round.time`, and the `time` argument of
  `topTimeSeries`, `topColumns`, `topIpAddresses`, `topMultimaps`,
  `savedOutliers`, `rankedOutliers` and `columnStatistics`. A client must send
  these values with an offset (for example `Z`) and query them as `DateTime`.
- **Breaking change:** Every `DateTime` value is written in RFC 3339 with `Z`
  and the shortest fraction that keeps it (for example
  `2026-03-15T15:00:04.12Z`) instead of `+00:00` with 0, 3, 6 or 9 fractional
  digits. In `columnStatistics`, each `batch_ts` is now this string instead of
  an integer.
- `DateTime` input no longer accepts a space before the offset or a ` UTC`
  suffix, and it now accepts other RFC 3339 and ISO 8601 forms such as `+09`,
  `+0900` and `20260315T150004Z`.
- Time inputs that are stored, or that look up a stored key (such as
  `insertTriageResponse` and `columnStatistics`), are refused with an error
  outside 1677-09-21 to 2262-04-11.
- The training window and the engine document start refuse a value with 10 or
  more fractional-second digits, or one after `9999-12-30T22:00:00.999999999Z`.
  Otherwise they accept and pass on the same text as before.
- Bumped `review-database` to 0.65.0, which stores timestamps in DB format 0.62
  and migrates a 0.61 database on start; there is no migration back.
- Timestamps in log and error messages use the same `Z` form.

## [0.59.0] - 2026-11-18

### Changed

- **Breaking change:** Bumped `jiff` to 1.0. The `jiff` types in this crate's
  public API, such as the `expires_at` argument of `HostOnboardingTicket::new`,
  are now jiff 1 types, so a consumer that names them must use jiff 1 as well.
  Bumped `review-protocol` to 0.27.0 and `review-database` to 0.64.0, which also
  move to jiff 1. The GraphQL schema and responses are unchanged.
- Log messages no longer carry the `user=` prefix. Logs now carry a `caller`
  field containing the client certificate's
  `<instance>.<service>.<host>.<domain>`, and a `role` field when a role is present.

## [0.58.0] - 2026-11-14

### Changed

- **Breaking change:** Bumped `review-protocol` to 0.26.0 (`AgentManager`
  implementations must match). Bumped `review-database` to 0.63.0; its store
  format stays at 0.61.0, so no migration. Both move Arrow to 57.3.2
  (RUSTSEC-2026-0442).
- `topTimeSeriesOfCluster` returns an error for a request whose zero-filled
  series would together hold more than 100,000 points, even when only
  `earliest` and `latest` are selected: `response budget exceeded: series
  length sum {sum}, limit 100000; narrow the query period using start and
  end`. A column holding two values more than the `i64` nanosecond range
  apart, which used to be returned as is, now fails with `cannot zero-fill
  column {columnIndex}: {error}`.
- An error while iterating events in RocksDB is reported as the field error
  `failed to read events`, instead of an answer built from the events read
  before it. This covers `edges` and `totalCount` of `eventList` and
  `eventListWithTriage`, which returned that partial page or count,
  `event(id:)`, which returned `null`, and the `eventCountsBy*` fields and
  `eventFrequencySeries`, which counted only those events. An event record
  that cannot be decoded is still skipped.

### Fixed

- `topTimeSeries` without `time` and `topTimeSeriesOfCluster` with neither
  `start` nor `end` no longer fail when the latest stored value is within two
  hours of the earliest representable time; the window starts at that time.

## [0.57.0] - 2026-11-12

### Changed

- **Breaking change:** `ServerConfig` has a required `manager_node_hostname:
  Option<String>`, the hostname of the node for the host the server runs on. A
  node is the Central Manager's exactly when its profile hostname equals this
  name; `None` keeps finding it by the host's OS hostname, as before.
- **Breaking change:** Bumped `review-protocol` dependency to 0.25.0.
  `AgentManager` takes review-protocol types, so an implementation must use
  review-protocol 0.25.0 as well.

### Fixed

- `nodeStatusList`'s `manager`, the `centralManagerTimeSources` query and the
  `setCentralManagerTimeSources` mutation find the Central Manager's node when
  `manager_node_hostname` names it, whatever the host's OS hostname is. A host
  whose OS hostname was neither its node's hostname nor that hostname's first
  label used to show the Central Manager as not running and could not read or
  set its upstream NTP servers.

## [0.56.0] - 2026-11-08

### Changed

- **Breaking change:** `kinds` on `EventListFilterInput` and
  `EventStandardFilterInput` is a list of the new `EventKind` enum, and an event
  matches when its own kind is one of the listed values. Strings are rejected
  with a GraphQL error, and an empty list matches no event.
- **Breaking change:** `eventCountsByKind` returns `EventKindEventCounter`,
  whose `values` are `EventKind` values, one per kind. Blocklist kinds are no
  longer merged into one "Blocklist" bucket, and HTTP threats are no longer
  split by attack kind but counted together as `HTTP_THREAT`. Each value can be
  passed back in `kinds` to select the events counted under it.
- Bumped `review-database` dependency to 0.62.0. Its store format stays at
  0.61.0, so a store written by 0.61 is served without migration.

### Fixed

- Filtering events by kind returns only events of the listed kinds. Words shared
  between kind names used to pull in other kinds as well: FTP Plain Text also
  returned LDAP Plain Text, Blocklist Conn returned both Tor kinds, and Tor
  Connection and Tor Connection (Conn) could not be told apart. Some kinds, such
  as Unusual Destination Pattern, matched nothing.

## [0.55.0] - 2026-11-04

### Added

- `StoreBuild.release` says whether a listed build is a release build, one made
  from the commit its version tag points at, as its signed package records;
  every other build is a test build.

### Changed

- `topTimeSeries` and `topTimeSeriesOfCluster` reject `cutoffRate` values
  above 1 during argument validation.
- **Breaking change:** `PackageDeployer::latest_build` is replaced by
  `update_target(target, installed)`, which answers the build an update of the
  installed build would offer, or the latest release build when nothing is
  installed; and `PackageDeployer::servable_builds` returns `ServableBuild`
  entries (a `BuildId` and whether it is a release build), newest first in the
  release order.
- `updateAvailable` follows the release order rather than build identity: with
  a release build installed only a newer release build is an update (a test
  build of the same version is not), with a test build installed any newer
  build is, and an older build never is. `storeBuildList` lists builds newest
  first in that order, and a `buildSelector` version resolves to that version's
  release build.

## [0.54.0] - 2026-10-30

### Added

- The `Agent` GraphQL type has `runAsRoot`, the applied "run as root" switch of
  a Sensor; `runAsRootDraft`, its unapplied change, null when there is none; and
  `privilegeProfile`, the privilege profile the host last confirmed applying,
  null for a Sensor whose build declares no profiles or that was never
  confirmed.
- `AgentInput` has `runAsRoot` and `runAsRootDraft`, and `AgentDraftInput` has
  `runAsRootDraft`, carried as the configuration and its draft are: a draft
  update cannot set the switch, and applying the node copies the draft into it.
  Applying a switch change with `applyNodeDraft` stores it and notifies no
  agent; `applyAgentConfig` then re-applies a Sensor whose privilege profile the
  change alters, and `applyNode` refuses such a change.
- The `installService` mutation has a `runAsRoot` argument, `false` by default,
  asking for the instance to run as root.
- The `insertNode` and `updateNodeDraft` mutations refuse a `runAsRootDraft`
  that is not null on an agent whose kind is not `SENSOR`, naming the agent.
- `applyAgentConfig` re-applies the installed build of a Sensor whose privilege
  profile, derived from its stored configuration's `dpdk_args` and its "run as
  root" switch, differs from the one its host last applied, instead of notifying
  it.
- `Agent.desiredPrivilegeProfile` is the privilege profile a Sensor's stored
  configuration and "run as root" switch derive.
- `AgentNotifyAttempt.errorCode` marks a failure that retrying the same apply
  cannot fix: `PROFILE_CLASSIFICATION`, `PROFILE_REFUSED` or
  `REAPPLY_ROLLED_BACK`.

### Changed

- **Breaking change:** `PackageDeployer` has a required `reapply` method, and
  `DeployError` has the variants `PrivilegeProfileNotDeclared` and
  `ReapplyRolledBack`.
- `applyNode` refuses an apply that would change a Sensor's privilege profile.
- **Breaking change:** `PackageDeployer::install` takes a final
  `run_as_root: bool`, whether the operator asked for the instance to run as
  root. For a build that declares privilege profiles the implementation sends
  `root` when it is set and `replay` when it is not; for a build that declares
  none it refuses it set.
- Bumped `review-database` dependency to 0.61.0 and `review-protocol` dependency
  to 0.24.0. The store format moves to 0.61.0, so a store in the previous
  `review-database` format must be migrated through `review-database` before
  this version serves it; the migration gives every agent the switch off, with
  no pending change and no recorded profile, and every recorded install or
  update operation no profile, and changes nothing else that this version
  serves. A backup taken before the migration is refused by the
  `restoreFromBackup` and `restoreFromLatestBackup` mutations, which leave the
  database open and serving; restore it offline through `review-database`,
  marked with the format it was taken at.

## [0.53.0] - 2026-10-30

### Added

- A TLS handshake that fails or times out on the HTTPS server is logged at
  WARN as `TLS handshake from <peer address> failed: <error>`, for example
  `peer is incompatible: NoKxGroupsInCommon` for a client that offers none of
  the server's key-exchange groups. Such failures were not logged before.

### Changed

- **Breaking change:** `ServerConfig` has a required
  `crypto_provider: Arc<rustls::crypto::CryptoProvider>`. The HTTPS server
  builds every TLS configuration from it, the first one and each one after a
  certificate reload, client-certificate verifier included, and no longer reads
  the process-default provider. Its key-exchange groups, cipher suites and
  protocol versions are the provider's: a provider with only TLS 1.3 cipher
  suites and X25519MLKEM768 as its only group makes the server accept only
  X25519MLKEM768 over TLS 1.3.

## [0.52.1] - 2026-10-29

### Changed

- Bumped `review-database` dependency to 0.60.1. Its store format stays in the
  0.60 series, so a store written by 0.60 is served without migration.

### Fixed

- The `restoreFromBackup` and `restoreFromLatestBackup` mutations return an
  error for a backup in another store format, such as one taken before the
  0.60.0 migration, or one whose format cannot be read, and leave the database
  open and serving. They used to replace the database with it and fail to reopen
  it, after which every request that used the database failed and the server
  could not start again. Such a backup is still restored offline through
  `review-database`, marked with the format it was taken at. A
  `restoreFromBackup` with a backup ID that does not exist, and a
  `restoreFromLatestBackup` when there is no backup, likewise return an error
  and leave the database open, where they used to leave it closed.

## [0.52.0] - 2026-10-29

### Changed

- Bumped `review-database` dependency to 0.60.0. Its store format moves to
  0.60.0, so a store written by 0.59 must be migrated through
  `review-database` before this version serves it; the migration deletes every
  stored data source, which the GraphQL API has not served since 0.49.0, and
  changes nothing else. A backup taken before the migration cannot be
  restored with the `restoreFromBackup` or `restoreFromLatestBackup`
  mutations, which replace the database with it before failing to open it;
  restore it offline through `review-database`, marked with the format it was
  taken at.

## [0.51.1] - 2026-10-29

### Fixed

- A customer deletion whose module removal succeeded but left the module's row
  recorded no longer waits for good and blocks every other customer's
  deletion: after 1 hour it stops on that host, naming the module, and is
  recorded `FAILED`.

## [0.51.0] - 2026-10-28

### Added

- Deleting a customer's data also deletes, in every Data Store the Central
  Manager lists, the customer's events and the periodic time series of its
  sampling policies. The Central Manager release that dispatches the requests
  carries this out, through two new `AgentManager` methods,
  `request_data_store_customer_deletion` and
  `data_store_customer_deletion_result`; an embedding application that does
  not implement them records each Data Store `FAILED` with "Not supported",
  which stops the deletion before its Data Stores are uninstalled and its
  nodes removed. `customerDataDeletionResult` reports each Data Store as a
  `DATA_STORE` result naming its server name,
  `<instance:03>.giganto.<hostname>`. Deleting a customer has its Sensors and
  Semi-supervised Engines delete their files, then uninstalls every module
  the Central Manager installed on its nodes, then deletes its data in the
  Data Store, then uninstalls the Data Stores on its nodes, and only then
  removes its nodes. Each host's uninstall is reported as a `MODULE_REMOVAL`
  result. A failure stops the deletion at that stage, and the results it did
  not reach are recorded `FAILED` saying where it stopped. What stays:
  - A sampling policy ID reused before `review-database` 0.57.0 made the IDs
    unique names the time series of every policy that held it, and deleting
    the customer of its last holder deletes all of them.
  - A host name used earlier by another customer's node names that
    customer's older events too. Nothing in the Data Store tells them apart,
    and deleting by the name deletes them.
  - A Data Store without an instance number, registered by hand, is not
    listed, so it is never asked, and the customer's data in it stays.
  - A module registered by hand, not installed by the Central Manager, is
    removed from the records only and keeps running.
  - A Data Store uninstalled with the customer leaves its data directory on
    the host.
  - The hosts' own operational logs, which Clumit Security keeps about
    itself, are not deleted.
  - The events of a host whose node was removed before the deletion stay;
    no Data Store is asked about a host name the customer's nodes no longer
    hold.
- `deleteCustomerData` takes `abandonHosts` and `abandonDataStores`, for
  retrying a stopped deletion that gives up hosts and Data Stores that are
  gone. Nothing is sent to them again, the modules on a given-up host are
  given up without reaching it, and their work is recorded `SUCCEEDED` with
  an "abandoned: …" error text naming what is left. The Central Manager never
  decides on its own that a host is gone. What stays:
  - The modules on a given-up host keep running and writing until their
    current certificates expire, and bootroot no longer renews them.
  - The customer's data in a given-up Data Store stays in it.
- `PackageDeployer::give_up_removal` drops a module's row, deregisters its
  identity and frees its instance number without reaching its host. Its
  default fails with "Not supported", which stops a give-up on that host.
- `CustomerDataDeletionTaskManager::begin_shutdown` blocks new deletion
  requests and tells the running deletion to stop without waiting for it, so
  that the embedding application can stop its own work before
  `shutdown_and_wait`.

### Changed

- **Breaking change:** `recover_customer_data_deletion_on_startup` is no
  longer `async`, takes only the store, and only scans the stored deletions.
  It returns `RecoveredDeletions`, which holds the remote targets to dispatch
  when their agents connect, and whose async `start` spawns the supervisor
  that resumes the unfinished jobs. `start` takes the package deployer, the
  agent manager and the task manager. It runs each job's stages from where
  the restart left them: it waits for the Sensor and Semi-supervised
  results, uninstalls the customer's modules, waits for the Data Stores
  already asked and asks the others, uninstalls the customer's Data Stores,
  and runs the Review stage. A deletion that had stopped is only waited on
  for its Sensor and Semi-supervised results.
- **Breaking change:** `serve` takes the package deployer as
  `SharedPackageDeployer` (`Arc<dyn PackageDeployer>`), so the embedding
  application can pass the same deployer to customer deletion recovery.
- **Breaking change:** the public `DeployError` enum gains the
  `UnderMaintenance` variant, which breaks callers that match on it
  exhaustively; the deployment mutations answer it with `MAINTENANCE`.
- A request for a customer whose data was already deleted, but which holds
  nodes, sampling policies, models or training definitions created since, is
  refused with `CUSTOMER_DATA_ALREADY_DELETED`. Once those are removed, a
  retry answers `ALREADY_COMPLETED`.
- A customer with no node left but with sampling policies, Unsupervised
  Engine models or training definitions is deleted too, where 0.50.0 answered
  `NO_TARGET`.
- A deletion waits for every Sensor and Semi-supervised result before it
  goes on, and a result not reported within an hour is recorded `FAILED`.
  When one fails, the deletion stops: the Review result is recorded `FAILED`
  with "stopped before this part: " and the first failure's error, and the
  customer's records stay until a retry, where 0.50.0 removed them whatever
  the Sensors and Semi-supervised Engines reported. A stopped deletion no
  longer blocks other customers' deletions; in 0.50.0 a result never
  reported stayed `IN_PROGRESS`, and every other customer was answered
  `BLOCKED_BY_ANOTHER_DELETION`.
- From the start of a customer's data deletion until it is complete, also
  while it is stopped, its nodes, services, sampling policies, models and
  training definitions cannot be changed, and no other node can take a host
  name saved in its job; such a change is refused with
  `CUSTOMER_DELETION_IN_PROGRESS`.
- Deleting a customer is refused with `DATA_STORE_IN_USE` while another
  customer, or the platform's system log collector, uses a Data Store on the
  customer's nodes. With a single Data Store, the system log collectors use
  it, so its node's customer can be deleted only after another Data Store is
  installed and the collectors are repointed.
- Bumped `review-database` dependency to 0.59.0. Its store format moves to
  0.59.0, so a store written by 0.58 must be migrated through
  `review-database` before this version serves it; the migration rewrites
  every stored customer deletion job with no periodic time series IDs.

## [0.50.0] - 2026-10-28

### Added

- `EngineInstance.lastDetectorId`: the highest detector id any applied or
  draft document of the instance has named, or 0.

### Changed

- **Breaking change:** `updateNodeDraft`, `applyNode` and `applyNodeDraft`
  refuse, on a node with a hostname, a document naming a detector id that is
  at most the engine instance's `lastDetectorId` and that neither its
  applied nor its draft document names, with `DUPLICATE_ENTRY` at that
  detector's `id`. This includes 0 and negative ids, which 0.49.0 accepted.
  The mark is kept per agent key and hostname, so an engine removed and
  installed again on the same host continues from it and its detectors need
  new ids.
- Deleting a customer's data also deletes its Unsupervised Engine models,
  with their clusters, outliers, rounds, statistics, indicators and
  classifiers, and its training definitions and their runs. While another
  customer's training definition, or a detector, names one of the customer's
  indicators, the Review deletion fails, saying which one; it can be retried
  once that reference is removed.
- Bumped `review-database` dependency to 0.58.0. Its store format moves to
  0.58.0, so a store written by 0.57 must be migrated through
  `review-database` before this version serves it; the migration gives every
  stored engine instance its detector-id mark.

## [0.49.0] - 2026-10-28

### Added

- A sampling policy is a draft until it is fixed. `SamplingPolicy.state`
  (`DRAFT` or `FIXED`) tells which; a draft's definition and name can change,
  and only a fixed policy's name can. `fixSamplingPolicy` fixes a policy, and
  nothing makes it a draft again.
- `assignSamplingPolicy` assigns a fixed policy to a Time Series Generator of
  its customer, or unassigns it when `nodeId` and `agentKey` are both null.
  With `fix: true` it fixes a draft and assigns it in one step. A policy in
  use by a timeseries training definition, detector or model cannot be
  unassigned, and moves only to a generator with the same Data Store.
- `SamplingPolicy.customerId` and `SamplingPolicy.assignee`.
- Training definitions take the `timeseries` method, with event kind
  `timeseries` and neither `[csv]` nor `min_token_length`,
  `max_token_length`, `max_data_len`, `long_pattern_len` or
  `suspicious_tokens`. Its sources, and those of a detector of a timeseries
  model, are the IDs of assigned sampling policies of the customer, all of
  one kind, column, interval, period and offset, and kept in the Data Store
  the definition or detector reads, which their generators must still write
  to. Once a timeseries model exists, its detectors, the clones made from
  it, and any update or retrain of its definition keep the shape of the
  policies it was trained on; a model none of whose trained policies is
  stored takes no detector and no clone. Sources that break this are
  refused with the new code `SOURCES_INCOMPATIBLE`, and a generator with no
  applied `giganto_name` with `DATA_STORE_NOT_INSTALLED`. A detector of any
  other model still takes only source names.
- `SamplingPolicy.dataStore`, the Data Store the policy's series are kept
  in; `SamplingPolicy.usedBy`, the training definitions, detectors and
  models that use the policy; and `SamplingPolicy.delivery`, which tells
  whether the policy is unassigned, withheld from its generator, or assigned
  to a generator that is offline or online.
- `TrainingDefinition.sourceDelivery` and `DetectorStatus.sourceDelivery`,
  the delivery of each sampling policy a timeseries definition or the
  applied detector reads.

### Changed

- **Breaking change:** `insertSamplingPolicy` takes the policy's
  `customerId`, and inserts a draft. Its `node` must be a sensor name, such as
  `piglet.sensor.example.com`, of one of that customer's nodes, and a draft's
  new `node` in `updateSamplingPolicy` one of the policy's customer.
  `updateSamplingPolicy` refuses a change to a fixed policy's definition.
- **Breaking change:** `get_sampling_policies(db, customer_id)` is replaced
  by `sampling_policies_for_generator(db, instance)`, which returns the
  policies assigned to that Time Series Generator, leaving out any whose
  customer is no longer the generator's node's, or whose sensor no longer
  belongs to that customer.
- **Breaking change:** `AgentManager::broadcast_crusher_sampling_policy` is
  replaced by `AgentManager::sampling_policies_changed`, which is given the
  generators whose policies changed and returns nothing. It is called after
  an assignment or a removal, and after `applyNode` or `applyNodeDraft`
  changes the customer or hostname of a node a generator's policies read or
  sit on. Inserting a policy no longer pushes every immutable policy to every
  connected generator of every customer.
- `removeSamplingPolicies` refuses a policy in use, listing its uses.
- `applyNode` and `applyNodeDraft` refuse to change a Time Series Generator's
  `giganto_name` while a policy assigned to it is in use, or in the same
  apply as a profile change after which a policy assigned to it could not be
  assigned to it again, and otherwise record the new Data Store for its
  policies.
- Bumped `review-database` dependency to 0.57.0. Its store format moves to
  0.57.0, so a store written by 0.56 must be migrated through
  `review-database` before this version serves it; the migration makes every
  stored sampling policy fixed and unassigned, and gives it the customer
  whose sensor its `node` names, if any.

### Removed

- The `TIMESERIES_UNSUPPORTED` refusal code: the timeseries method is
  accepted.
- The `immutable` argument of `insertSamplingPolicy` and field of
  `SamplingPolicyInput`, and `SamplingPolicy.immutable`. A policy's `state`,
  `fixSamplingPolicy` and `assignSamplingPolicy(fix: true)` replace them.
- The data-source API: the `dataSourceList` query, the `insertDataSource`,
  `updateDataSource` and `removeDataSource` mutations, and the `DataSource`,
  `DataSourceConnection`, `DataSourceEdge`, `DataSourceInsertInput`,
  `DataSourceUpdateInput`, `DataType` and `DataSourceTotalCount` types.
  REconverge has not read data sources since 0.56.0.
- The deprecated `ModelDigest.dataSource` field, which was always null.

### Fixed

- Sampling policies are scoped to customers. A caller scoped to customers
  lists and counts only their customers' policies in `samplingPolicyList`,
  and is refused reading, inserting, updating or removing any other policy.
  A policy with no customer is visible to unscoped callers only.
- `removeSamplingPolicies` checks every ID before removing any, so a refused
  ID leaves every policy in place, and removes a repeated ID once instead of
  failing after the first removal.
- Deleting a customer's data removes the customer's sampling policies.
- A removed sampling policy's ID is never given to a new policy, also for
  policies removed before the upgrade, so a new policy no longer inherits a
  removed one's time series and checkpoint.

## [0.48.1] - 2026-10-25

### Fixed

- The Central Manager's node is recognized when the host's OS hostname is its
  short name, such as `manager`, and the node is registered with the fully
  qualified name, such as `manager.example.com`. Its status now reports it as
  the Central Manager, and the upstream NTP servers of its host can be read
  and set instead of failing with "the Central Manager node is not
  registered".

## [0.48.0] - 2026-10-23

### Added

- `systemLogCollectorList`, `setSystemLogCollectorDataStore` and
  `updateSystemLogCollector`, for System Administrators: they list each
  host's operational log collector with its build, connection, Data Store,
  last install refusal and latest operation attempt, choose its Data Store,
  and update its build.
- The `SystemInstance` member of the `updateService` and `removeService`
  results, returned when the instance is the host's operational log
  collector.
- `PackageDeployer::system_log_collectors`,
  `set_system_log_collector_data_store` and `update_system_log_collector`,
  whose default implementations return an error.

### Changed

- **Breaking change:** The public `DeployError` enum gains the
  `SystemInstance { host }` variant, which breaks callers that match on it
  exhaustively.
- Bumped `review-database` dependency to 0.56.0. Its store format moves to
  0.56.0, so a store written by 0.55 must be migrated through
  `review-database` before this version serves it; the migration adds the
  empty system log collectors table and changes nothing else.

## [0.47.0] - 2026-10-23

### Added

- `ModelDigest.method`, `eventKind`, `customerId`, `instance`, `trainedAt` and
  `previousTrainingResult`, which expose a model's record: the clustering
  method it was trained with (`ModelMethod`: `MULTIDIMENSION`, `PREFIX` or
  `TIMESERIES`), the event kind it was trained on, the customer it belongs to,
  the engine instance it belongs to (`ModelInstance`, null when it has none),
  when its current result was trained, and the summary of its previous
  training result (`PreviousTrainingResult`: when it was trained, its version,
  its cluster and outlier counts, and the training definition and run id that
  trained it), null when it has none.
- Training definitions of Unsupervised Engine models: `trainingDefinitions`
  and `trainingDefinition` read them (`TrainingDefinition`, with its state,
  model, active run and last run), and `insertTrainingDefinition`,
  `updateTrainingDefinition` and `removeTrainingDefinition` write them. A
  definition is the TOML document review-protocol documents; it is refused
  unless it parses with no key outside the schema, uses the `multidimension`
  or `prefix` method with an event kind the method takes, stays within the
  bounds of a training, lists each source once and only sources of its
  instance's customer, reads an installed Data Store at one of its own
  addresses (another address only for a System Administrator, or kept from
  the stored definition), and names an indicator of its customer.
- Model runs: `trainModel` trains a definition, `cloneModel` clones a model
  from the definition that trained it into a new model, to another customer
  only for a System Administrator, and `cancelModelRun` cancels a run, each
  relayed to the engine instance; `modelRuns` lists a model's runs
  (`ModelRun`). A clone run to another customer is not shown to the source
  customer.
- `removeModel`, which deletes a model unless an engine document names it, a
  run of it is active, or an engine document or another definition names one
  of its indicators, and `assignModel`, which gives a model with no instance
  an instance of its customer.
- `ModelDigest.state`, `definition`, `trainedDefinition`, `trainedRunId`,
  `trainingSources`, `activeRun` and `detectors`: the state of the model's
  training definition, the definition of its next training, the definition
  and run that trained its current result, the sources of that definition,
  its active run, and the engine document detectors that name it.
- `AgentManager::train_model`, `clone_model` and `cancel_run`, which relay run
  requests to an engine instance, and `EngineRefused`, the error they return
  when the instance refused a request.
- `runDetectorOnce`, which asks an Unsupervised Engine instance to run one
  round of a detector of its applied document now, refused while the instance
  is stopped; and `startEngineInstance` and `stopEngineInstance`, which start
  an instance, and stop and disable it, through its node's Host Agent.
- `engineInstance`, which reads whether an Unsupervised Engine instance is
  stopped and the last status each of its detectors reported
  (`DetectorStatus`: its state, when its last round finished, the round's
  outcome and reason, its event count and its sources' states).
- `AgentManager::run_detector_once`, `start_engine_instance` and
  `stop_engine_instance`, which relay run once, start and stop requests for
  an engine instance, and whose default implementations return an error.
- The `previous` argument of `clusters`, `outliers`, `rankedOutliers`,
  `savedOutliers`, `roundsByModel`, `roundsByCluster`, `columnStatistics` and
  `topIpAddressesOfCluster`. With `previous: true` they read the model's
  previous training result, and return empty results for a model that has
  none.
- The `extensions.code` values `INDICATOR_IN_USE`, `INDICATOR_MODEL_CHANGE`
  and `NOT_FOUND`, each with the extensions `field` and `value`, and those of
  the training definition, run and model mutations: `INVALID_DOCUMENT`,
  `UNKNOWN_FIELD`, `FIELD_NOT_ALLOWED`, `DUPLICATE_ENTRY`, `BOUND_VIOLATED`,
  `TIMESERIES_UNSUPPORTED`, `EVENT_KIND_NOT_ALLOWED`, `SOURCE_NOT_ALLOWED`,
  `DATA_STORE_NOT_INSTALLED`, `ADDRESS_OVERRIDE_FORBIDDEN`,
  `INDICATOR_NOT_ALLOWED`, `NAME_TAKEN`, `NAME_INVALID`, `FIELD_FIXED`,
  `INSTANCE_NOT_ELIGIBLE`, `INSTANCE_STOPPED`, `INSTANCE_UNREACHABLE`,
  `ENGINE_REFUSED`, `RUN_IN_PROGRESS`, `RUN_NOT_ACTIVE`, `MODEL_IN_USE`,
  `CROSS_CUSTOMER_FORBIDDEN`, `ASSIGN_REFUSED`, `MODEL_NOT_OF_INSTANCE` and
  `CUSTOMER_CHANGE_REFUSED`; and `DETECTOR_NOT_FOUND`, which `runDetectorOnce`
  returns.
  `INDICATOR_IN_USE` also names what uses the indicator: `detectorId`, `nodeId`
  and `agentKey` for a detector of an engine document, or `definition` for a
  training definition. `insertNode`, `updateNodeDraft`, `applyNode` and
  `applyNodeDraft` return the codes of an Unsupervised Engine agent's engine
  document, with `detectorId` on a detector's refusal, and
  `CUSTOMER_CHANGE_REFUSED`, which names another customer's detector
  (`detectorId`, `nodeId` and `agentKey`) or training definition
  (`definition`) only to a System Administrator.
- Added the `customerDataDeletionResult` GraphQL query for system administrators
  to view per-service deletion status, timestamps, and errors.

### Changed

- Model, cluster, outlier, round, statistics, CSV column extra and indicator
  reads and writes, and `rankedOutlierStream`, are limited to the caller's
  customers. A read or write of another customer's model is refused with
  `Forbidden`; `models`, `indicatorList` and `rankedOutlierStream` leave such
  models out, and `indicator` returns null for such an indicator. An unknown
  model id is refused with `NOT_FOUND`.
- `preserveOutliers` is open to Security Administrators for their customers'
  models.
- **Breaking change:** `insertIndicator`, `updateIndicator` and
  `removeIndicator` are limited to System Administrators. `updateIndicator`,
  `removeIndicator` and an `insertIndicator` over an existing name are refused
  while an engine document or a training definition names the indicator, and
  are refused when they would move it to another model. `removeIndicator`
  removes all or none.
- **Breaking change:** `ModelDigest.dataSource` is nullable, deprecated and
  always null.
- **Breaking change:** `insertNode`, `updateNodeDraft`, `applyNode` and
  `applyNodeDraft` refuse an Unsupervised Engine agent's draft unless it is a
  valid engine configuration. It must name only its instance's models and its
  customer's sensors, indicators and installed Data Stores; before, any TOML
  was accepted. Refusals carry a code in `extensions.code`.
- A node's customer can no longer be changed while one of its Unsupervised
  Engine instances owns a model or training definition.
- A node can no longer take a customer or hostname whose `piglet.` or
  `reproduce.` name another customer's engine configuration or training
  definition lists.
- Bumped `review-database` dependency to 0.55.0. Its store format moves to
  0.55.0, so a store written by 0.53 or 0.54 must be migrated through
  `review-database` before this version serves it. The migration removes every
  stored model with its clusters, outliers, rounds, scores, column statistics,
  time series, CSV column extras, model indicators and classifier files, and a
  snapshot of the states database cannot roll it back.

### Fixed

- `models` pages report `hasNextPage` and `hasPreviousPage`.
- `clusters` pages follow size order across pages.
- `savedOutliers` pages are filled with saved outliers up to the requested
  size, and `hasNextPage` and `hasPreviousPage` consider only saved outliers.

## [0.46.0] - 2026-10-22

### Added

- `LOG_COLLECTOR` in `AgentKind`, the kind of the Log Collector (REproduce),
  deployed from the `reproduce` package. Module install, update and removal,
  `storeBuildList`, `configTemplates`, bind-address recommendation,
  operation-attempt queries and package upload by a System Administrator or
  Security Administrator accept `reproduce`.
- The `ManifestFormatUnsupported` member of the `installService`,
  `updateService` and `updateCoreComponent` results, returned when the target
  host's Host Agent cannot read the package's manifest format. It carries the
  host, the package's format version and the inclusive range the host reads.

### Changed

- **Breaking change:** The public `DeployError` enum gains the
  `ManifestFormatUnsupported { host, format_version, min, max }` variant,
  which breaks callers that match on it exhaustively.
- Bumped `review-database` dependency to 0.54.0, which adds
  `AgentKind::LogCollector`. Its store format stays in the 0.53 series, so a
  store written by 0.53 is served without migration.

## [0.45.0] - 2026-10-22

### Added

- Added the `deleteCustomerData` GraphQL mutation for system administrators
  to delete customer events, hosts, traffic filters, nodes, associated
  agents and external services, owned networks, and allowlists/blocklists.
  It supports remote deletion requests to Sensor and SemiSupervised,
  persisted per-service progress, failed-service retries, startup recovery,
  and waiting for active deletion during shutdown.
- `NodeStatus.timeSync`, the node's time synchronization as its Host Agent
  reports it: whether the service is enabled, whether the clock is
  synchronized, the source in use and the last measured offset in seconds. It
  is null when the Host Agent is not connected, does not support the request,
  fails it or does not answer within 6 seconds. `nodeStatusList` asks each
  node's Host Agent for resource usage, ping and time synchronization at once.
- The `centralManagerTimeSources` query, which returns the Central Manager
  node's ID and the upstream NTP servers of its host, and the System
  Administrator-only `setCentralManagerTimeSources` mutation, which replaces
  them. Both go through the host's Host Agent; a refusal by it is returned as
  the error message, and both fail with "the Central Manager host did not
  answer in time" after 10 seconds without an answer. An error from the
  mutation other than a validation refusal, the 10-second deadline included,
  may leave the new list applied; read it again before retrying.
- `AgentManager::time_sync_status`, `AgentManager::time_sources` and
  `AgentManager::set_time_sources`, with `backend::TimeSyncStatus`. Their
  default implementations return an error, so `timeSync` is null and both
  operations fail with `Not supported`.

### Changed

- **Breaking change:** The public `AgentManager` trait gains the required
  `request_customer_data_deletion` method, which `deleteCustomerData` uses to
  send deletion requests to Sensor and SemiSupervised. It has no default
  implementation, so embedders must implement it.
- **Breaking change:** The public `serve` function takes a required
  `customer_data_deletion_manager: Arc<CustomerDataDeletionTaskManager>`
  parameter after `host_onboarder`. Embedders must create one and pass it.
- Integer trend counts in `topTimeSeries` and `topTimeSeriesOfCluster` now map
  negative values to zero and round other values to the nearest integer, with
  exact halves toward the larger integer.
- `topTimeSeries` segmentation and regression use the untruncated trend and
  corrected segment boundaries. This can affect line segments, statistics,
  included clusters, and sorting.
- Non-finite trends and trends with unrepresentable integer counts are treated
  as computation failures: `topTimeSeries` omits the affected cluster and
  `topTimeSeriesOfCluster` returns an empty `seriesTrend`.
- Bumped `review-protocol` dependency to 0.23.0. An embedding application must
  link the same release, since `AgentManager` uses its types.

## [0.44.0] - 2026-10-19

### Added

- The `networkLists` query and the `replaceNetworkLists` and
  `removeNetworkLists` mutations, which replace a customer's whole allowlist
  and blocklist at a revision. A revision lower than the stored one is refused
  with `STALE_REVISION`, and a change is pushed to the customer's
  semi-supervised agents.

### Changed

- `get_allow_networks` and `get_block_networks` return the customer's lists
  from the network lists table again (0.43.0 returned empty groups), so
  semi-supervised agents and REconverge receive what `replaceNetworkLists`
  stored.
- A node whose customer changes now also receives the new customer's allowlist
  and blocklist.
- Bumped `review-database` dependency to 0.53.0. Its store format moves to
  0.53.0, so a store written by 0.52 must be migrated through
  `review-database` before this version serves it; the migration adds the
  empty network lists table and changes nothing else.

## [0.43.0] - 2026-10-18

### Changed

- **Breaking change:** For embedders that used `auth-jwt`:
  `ServerConfig.authenticator` is required, `serve` requires a client
  certificate during the TLS handshake, agent lookup keys use `.`
  (`001.hog.<host>`), `get_customer_networks` reads the customer networks
  table, `Event.sensor` names a sensor `<service>.<hostname>`, and the
  `directions` filter classifies each event by its own customer's networks.
- `get_allow_networks` and `get_block_networks` return an empty group for every
  customer, because review-database no longer stores allow or block networks;
  their signatures are unchanged.
- Bumped `review-database` dependency to 0.52.0. Its store format moves to
  0.52.0, so a store written by 0.51 must be migrated through
  `review-database` before this version serves it; the migration deletes every
  stored account, access token, saved filter, customer, allow network, block
  network and network tag, and keeps customer networks.

### Removed

- The customer API: the `customerList` and `customer` queries, the
  `insertCustomer`, `updateCustomer` and `removeCustomers` mutations, and the
  `Customer`, `CustomerConnection`, `CustomerEdge`, `CustomerNetwork`,
  `CustomerNetworkInput` and `CustomerUpdateInput` types. Customer networks
  are managed with `customerNetworks`, `replaceCustomerNetworks` and
  `removeCustomerNetworks`.
- The `origCustomer`, `respCustomer`, `origCustomers` and `respCustomers`
  fields of event types, and the `customers` field of `EventListFilterInput`
  and `EventStandardFilterInput`.
- The allow and block network GraphQL API: the `allowNetworkList` and
  `blockNetworkList` queries, the `insertAllowNetwork`, `updateAllowNetwork`,
  `removeAllowNetworks`, `insertBlockNetwork`, `updateBlockNetwork` and
  `removeBlockNetworks` mutations, and the `AllowNetwork`,
  `AllowNetworkConnection`, `AllowNetworkEdge`, `AllowNetworkInput`,
  `BlockNetwork`, `BlockNetworkConnection`, `BlockNetworkEdge` and
  `BlockNetworkInput` types. Allow and block lists can no longer be changed
  through REview's GraphQL API, so review-web no longer sends them to Hogs.
- The network tag API: the `networkTagList` query, the `insertNetworkTag`,
  `removeNetworkTag` and `updateNetworkTag` mutations, the `networkTags` field
  of `EventListFilterInput` and `EventStandardFilterInput`, the `tagIds`
  argument of `insertNetwork`, and the `tagIds` fields of `NetworkUpdateInput`
  and `Network`.
- **Breaking change:** The `auth-jwt` and `auth-mtls` features. review-web now
  always authenticates with a client certificate and a Context JWT, as
  `auth-mtls` builds did; embedders remove the feature from their dependency
  declaration.
- The sign-in, account and saved-filter GraphQL API that `auth-jwt` builds
  served: the `account`, `myAccount`, `accountList`, `signedInAccountList`,
  `comprehensiveUserList`, `expirationTime`, `accountLockoutPolicy`,
  `filterList` and `filter` queries, and the `signIn`,
  `signInWithNewPassword`, `signOut`, `forceSignOut`, `refreshToken`,
  `issueAimerToken`, `insertAccount`, `resetAdminPassword`, `removeAccounts`,
  `removeAccountsExact`, `updateAccount`, `updateExpirationTime`,
  `updateAccountLockoutPolicy`, `updateLanguage`, `updateTheme`,
  `updateMyAccount`, `unlockAccount`, `unsuspendAccount`, `insertFilter`,
  `removeFilters` and `replaceFilter` mutations.
- The GraphQL Playground, static file serving, the reverse proxies, the
  loopback authentication bypass with `REVIEW_WEB_DISABLE_LOCAL_AUTH_BYPASS`,
  and the `REVIEW_ADMIN` initial administrator.
- The public Rust items only `auth-jwt` builds had: `review_web::archive` with
  `archive::Config`; `review_web::auth::create_token`, `decode_token`,
  `update_jwt_expires_in`, `update_jwt_secret`, `validate_token`,
  `insert_token`, `revoke_token`, `AuthError` and the `Claims` type
  `decode_token` returns; `review_web::graphql::account` and everything in it
  (`set_initial_admin_password`, `expiration_time`, `init_expiration_time`,
  `SignedInAccount`, `MyAccount` and `ComprehensiveUserAccount`); the
  `document_root`, `reverse_proxies`, `client_cert_path` and `client_key_path`
  fields of `ServerConfig`; and `impl From<AuthError> for review_web::Error`.
- The `minireview` example.

## [0.42.1] - 2026-10-18

### Added

- `dataStoreEndpoints` lists every installed Data Store (Giganto) instance with
  the certificate name, port and addresses REview uses to reach it, so a client
  can read a Data Store without resolving names itself.

## [0.42.0] - 2026-10-17

### Changed

- `topTimeSeries` and `topTimeSeriesOfCluster` now accept `DateTime` for
  `start` and `end` instead of integer nanoseconds. Clients must replace
  integer bounds with RFC 3339 timestamp strings and change GraphQL `Int`
  variables for these bounds to `DateTime`. `TimeSeriesResult.earliest`/`latest`
  and `TimeRange.lower`/`upper` now use `DateTime` instead of `NaiveDateTime`,
  returning RFC 3339 strings with an explicit UTC offset; clients must update
  their response handling.
- `eventListWithTriage` errors for an exclusion that cannot be built now name
  the failing `triage.exclusions[i]` entry and field, and include the
  underlying cause.
- `updateTorExitNodeList` now also sends the stored list to connected Hogs
  when the embedding application supports it, so a running Hog receives an
  update without reconnecting. A failed send is logged and does not fail the
  mutation.

### Fixed

- Corrected nanosecond zero-filling in `topTimeSeries` and aligned trends and
  line regressions with the filled series. Invalid timestamps and aggregate
  computation or response series budget overruns now return GraphQL errors.

## [0.41.0] - 2026-10-16

### Changed

- `topTimeSeries` and `topTimeSeriesOfCluster` now accept `trendiOrder: 0`
  for an identity trend filter without smoothing. Trend computation uses
  vinum 2.0.0, so other computed trend values may change. When `cutoffRate`
  multiplied by the number of points is 1 or less, trend computation fails;
  `topTimeSeries` omits the affected cluster and `topTimeSeriesOfCluster`
  returns an empty `seriesTrend`.
- `POST /api/package/upload` now refuses a `bootroot-agent` or
  `bootroot-remote` package for every role, System Administrators included,
  with `PACKAGE_NOT_PERMITTED` (403), and leaves the store unchanged. Builds of
  either now reach the store only through the installer, which stages them
  with the Trust Anchor update they belong to, or through a package ingest on
  the REview host itself. `updateCoreComponent` and `storeBuildList` still
  accept both, and System Administrators can still upload `bootler-security`.
- Bumped `review-database` dependency to 0.51.0. The new version uses
  `aws-lc-rs` instead of `ring` for password hashing and still verifies hashes
  made with `ring`. Its store format stays in the 0.50 series, so a store
  written by 0.50 is served without migration.
- review-web now enables the `aws_lc_rs` feature of `rustls` instead of `ring`,
  and the `minireview` executable selects the `aws-lc-rs` provider at startup.
  An application embedding `review-web` that selects `rustls::crypto::ring`
  must enable the `ring` feature of `rustls` itself.

### Fixed

- Fixed panics in `topTimeSeries` and `topTimeSeriesOfCluster` when computing
  trends with small cutoff frequencies, including those produced by large
  `cutoffRate` values.
- `topTimeSeries`, `savedOutliers`, and `rankedOutliers` now reject `time`
  values outside the signed 64-bit nanosecond range, as do `rankedOutliers`
  for `filter.time.start` and `filter.time.end`, and `rankedOutlierStream`
  for `start`. These values previously fell back to the Unix epoch; they
  now return a GraphQL range error before query or subscription work begins.
- `topColumns` and `topIpAddresses` no longer panic or select the wrong
  clusters when the sizes of a model's clusters sum past the signed 64-bit
  range. Selection is unchanged when the sum fits.
- `eventListWithTriage` now returns an error for an IP address exclusion whose
  network filter cannot be built, such as a range from an IPv4 to an IPv6
  address, instead of applying an exclusion that excludes nothing. A domain
  exclusion list too large to compile now returns an error instead of
  panicking.

## [0.40.0] - 2026-10-15

### Changed

- `topTimeSeries` and `topTimeSeriesOfCluster` now reject `trendiOrder`
  outside 1–20 inclusive and `cutoffRate` at or below 0. Both arguments are
  dimensionless; `cutoffRate` has no upper limit. Omitted or null values
  retain defaults of 4 and 0.1, respectively.
- `eventStream` and `rankedOutlierStream` now reject `fetchInterval` outside
  1–86400 seconds (one day) inclusive. Omitted or null values retain defaults
  of 20 and 60 seconds, respectively. Invalid ranges return GraphQL argument
  validation errors before resolver execution.

### Fixed

- Corrected the descriptions of `DeployDisposition` and its `ACCEPTED` value,
  which covers any update answered before its outcome is known, such as an
  update of REview, roxyd or aice-web-next, of `updateAvailable`, which
  compares the installed build with the store's most recently accepted build
  rather than with a newer one, and of `updateCheckFailed`, which reports
  whether looking up that build failed.

## [0.39.0] - 2026-10-13

### Added

- Added `eventSensorNames` to the `Sensor` rows of `customerSensorList` in
  `auth-mtls` builds. It lists the names events from the node's sensors carry
  in `Event.sensor`, such as `piglet.sensor.example.com`; in these builds
  `hostFqdn` no longer equals `Event.sensor`, and its description now says so.
- Added the `customerNetworks` query and the `replaceCustomerNetworks` and
  `removeCustomerNetworks` mutations in `auth-mtls` builds, for System and
  Security Administrators scoped to the customer. They read and write the
  networks a customer owns, keyed by customer ID alone, without requiring a
  `customers` entry. A replacement carries the customer's full set and a
  revision; a revision lower than the stored one is refused with the error code
  `STALE_REVISION`. A replacement or removal that changes the customer's
  networks is sent to the hog agents of the customer's nodes.

### Changed

- In `auth-mtls` builds, the `directions` filter of `EventListFilterInput`
  treats as internal only the `Intranet` and `Gateway` networks of the event's
  own customer, taken from the customer networks table, instead of those of
  every customer. Events from a sensor with no node or customer match no
  direction.
- **Breaking change:** In `auth-mtls` builds, hog's internal network list, both
  pulled and pushed, comes from the customer networks table instead of the
  `customers` table (`get_customer_networks` reads that table), and
  `updateCustomer` no longer sends networks to hog. A deployment sends hog an
  empty list until its customer networks are written.
- Bumped `review-database` dependency to 0.50.0. Its store format moves to the
  0.50 series, so a store written by 0.49 must be migrated through
  `review-database` before this version serves it.
- `auth-mtls` builds now require a client certificate during the TLS handshake;
  previously, connections without one were accepted at the TLS layer.

### Fixed

- In `auth-mtls` builds, the `sensors` filter of `EventListFilterInput`, used
  by `eventList` and the other event queries, now matches the sensor service
  names events carry (`<service>.<hostname>`, for example
  `piglet.sensor.example.com`) instead of the node hostname, which no event
  carries. Customer-scoped access to `event(id:)` uses the same names.
- In `auth-mtls` builds, a customer-scoped caller that does not pass `sensors`
  in `EventListFilterInput` now sees only events of its customers' sensors;
  it previously saw events of every sensor.

## [0.38.0] - 2026-10-13

### Added

- Added the `latestInstall(host:, target:)` query for System and Security
  Administrators, accepting module package-ids only. It returns the most recent
  install attempt of a module on a host, running or finished, or null when
  there is none, so a client can show an install that failed after it stopped
  watching it, with its `failureKind` and any `cleanupOwed`.

### Changed

- **Breaking change:** `ServerConfig.document_root`, `client_cert_path` and
  `client_key_path` are now available only in `auth-jwt` builds. Embedders must
  pass these fields only when `auth-jwt` is enabled. `auth-mtls` builds no
  longer serve static files; requests to unmatched routes return 404.
- `eventFrequencySeries` now requires explicit, non-null `filter.start` and
  `filter.end` and rejects requests exceeding 10,000 buckets before reading
  events. Calls that omitted bounds must provide both; calls exceeding the
  limit must increase `period` or narrow the time range. Accepted requests
  retain start-aligned buckets over `[start, end)`, zeros for empty buckets,
  and partial final buckets. Valid empty or reversed ranges return an empty
  list; invalid filters, periods, and unsupported timestamps still return
  errors. Wide ranges and large periods now use overflow-safe arithmetic.

## [0.37.0] - 2026-10-06

### Added

- Added the optional `configTemplate` argument on `installService`, naming the
  first-install configuration template.
- Added `ConfigTemplateRequired { target }`,
  `ConfigTemplateNotApplicable { target }` and
  `UnknownConfigTemplate { target, configTemplate }` members to
  `installService`'s result union. Their remedies are to choose a template,
  drop the field, and refresh the template list, respectively.
- Added the `configTemplates(target:)` query for System and Security
  Administrators, accepting module package-ids only. It returns
  `ConfigTemplateList` with `required` and `templates` of
  `ConfigTemplate { id, name, description }`, whose name and description are
  `LocalizedText { en, ko }`. It never returns a template's content.

### Changed

- Added `config_template: Option<String>` to `PackageDeployer::install`, after
  `bind_addrs`. This is a breaking API change for trait implementers.
- Added the required `PackageDeployer::config_templates` method with the public
  `ConfigTemplateCatalog`, `ConfigTemplateSummary` and `LocalizedText` types.
  It returns the target's requirement and template metadata in catalog order,
  with an error if the catalog could not be read. It has no default
  implementation, so this is a breaking API change for trait implementers.
- Added `ConfigTemplateRequired { target }`,
  `ConfigTemplateNotApplicable { target }` and
  `UnknownConfigTemplate { target, config_template }` to `DeployError`. This is
  a breaking API change for callers that match on it exhaustively.
- Bumped `review-database` dependency to 0.49.0. The new version persists an
  install's configuration template id on its install intent and operation
  attempt, and its store format moves to the 0.49 series, so a store written
  by 0.48 must be migrated through `review-database` before this version serves
  it.
- Bumped `review-protocol` dependency to 0.21.0. The new version carries the
  configuration template id on a node package install request and adds the
  two install refusals for it.
- `AgentManager::get_resource_usage` now returns review-protocol's
  `ResourceUsage` in place of roxy's, and the `ResourceUsage` that `backend`
  and `graphql` re-export is now review-protocol's type. This is a breaking
  API change for callers that implement `AgentManager`.
- `nodeStatusList` now reads the resource usage and ping of the host the
  Manager runs on through `AgentManager`, as for every other host, instead
  of measuring the usage locally and reporting a ping of 0. When
  `AgentManager` cannot answer for that host, its usage fields and `ping`
  are null. An `AgentManager` implementation now receives
  `get_resource_usage` and `ping` calls for the Manager's own hostname.
- `nodeReboot` and `nodeShutdown` no longer refuse the host the Manager runs
  on; the request goes to `AgentManager::reboot` or `AgentManager::halt` as
  for any other host.

### Removed

- The `processList` GraphQL query and its `Process` type.
- The `AgentManager::get_process_list` method and the `Process` type
  re-exports. This is a breaking API change for callers that implement
  `AgentManager`.

## [0.36.0] - 2026-10-05

### Added

- Added the `storeBuildList(packageId:)` GraphQL query, which lists the builds
  the store serves for a module or core-component package, newest-accepted
  first, each as a `version` and `commit` pair. System and Security
  Administrators can list a module package; a core-component package requires a
  System Administrator. A store that cannot be read, or that still has a build
  of the package pending verification, answers with an error rather than an
  empty list.
- Added a closed `code` field beside the existing `error` text on every refusal
  that `POST /api/package/upload` and `POST /api/trust/generation` answer
  after authentication, so a caller can branch on the code rather than on the
  wording. The upload route answers `ROLE_NOT_PERMITTED`, `SIGNATURE_INVALID`,
  `MANIFEST_INCOMPLETE`, `PACKAGE_NOT_PERMITTED`, `TOO_LARGE`, `TRANSPORT` and
  `UNAVAILABLE`; the trust-generation route answers `ROLE_NOT_PERMITTED`,
  `SIGNATURE_INVALID`, `MALFORMED`, `EPOCH_NOT_NEWER`, `TOO_LARGE`,
  `TRANSPORT` and `UNAVAILABLE`. An `EPOCH_NOT_NEWER` refusal also carries
  `submittedEpoch` and `activeEpoch` as JSON numbers. Response statuses and
  `error` texts are unchanged, and an authentication failure still answers
  `401` with only an `error` field.
- Added the `installedBuildWithdrawn` and `withdrawalCheckFailed` fields to
  `Agent`, `ExternalService`, `AgentSnapshot`, `ExternalServiceSnapshot` and
  `CoreComponent`. `installedBuildWithdrawn` is `true` when the trust generation
  active for the response withdraws the row's installed build, which stays
  installed until the row is moved to another build. `withdrawalCheckFailed` is
  `true` when that check failed, and `installedBuildWithdrawn` is then `false`,
  so `false` means "not withdrawn" only when `withdrawalCheckFailed` is also
  `false`. Both are `false` for a row with nothing installed, a kind no package
  deploys, and an installer-managed core component.
- Added a `BuildNotServable` member, carrying the package-id as `target`, to the
  result unions of `installService`, `updateService` and `updateCoreComponent`.
  It is returned when the store will not serve the selected build, such as one
  withdrawn after the build list was read, and its remedy is to choose another
  build.
- Added the `failureKind` field to `OperationAttempt` and the
  `OperationFailureKind` enum it returns, which says why an attempt that ended
  `FAILED` failed as a closed remedy group: `HOST_DISK_SPACE`,
  `HOST_AGENT_UNSUPPORTED`, `HOST_NOT_PREPARED`, `UNMANAGED_INSTANCE`,
  `SERVICE_FAILED`, `NOT_APPLIED`, `TRUST_ANCHOR_REFUSED`,
  `BUILD_NOT_SERVABLE`, `NO_CONFIRMATION` or `OTHER`. The field is non-null
  exactly when `outcome` is `FAILED`, and null otherwise; the value is the one
  stored on the attempt record, and an attempt that failed before the store was
  migrated reads `OTHER`.

### Changed

- Added the required `servable_builds` method to the public `PackageDeployer`
  trait. It returns every build the store would resolve for a package-id
  through a build selector, ordered newest-accepted first so that its first
  entry is the build `latest_build` returns; it returns an empty list only
  when the store holds no servable build, and an error when the store cannot
  be read or any build of the package is still pending verification. It has
  no default implementation, so this is a breaking API change for callers
  that implement the trait.
- Added the required `is_build_withdrawn` method to the public
  `PackageDeployer` trait. It answers whether the trust generation active
  when it is called withdraws a build of a package-id; `false` means that
  generation does not withdraw it and nothing else, and a check that could
  not complete is an error, never `false`. It has no default implementation,
  so this is a breaking API change for callers that implement the trait.
- Added the `BuildNotServable { target }` variant to the public `DeployError`
  enum. This is a breaking API change for callers that match on it
  exhaustively.
- `updateCoreComponent` and `POST /api/package/upload` now accept
  `bootroot-agent`, `bootroot-remote` and `bootler-security`, the programs an
  operator places on a host onboarded with `roxyd join`, as host-scoped core
  packages, for System Administrators only.
- Bumped `review-database` dependency to 0.48.0. The new version records a
  failure kind on every operation attempt that ended `Failed`, and its store
  format moves to the 0.48 series, so a store written by 0.47 must be migrated
  through `review-database` before this version serves it.
- The Security Monitor role can now read `nodeList`, `node` and
  `nodeStatusList`, limited to the nodes of its own customers. It sees what a
  Security Administrator sees on those nodes, including node profiles and
  their drafts, agent and external service configurations and drafts, and the
  install state and latest operation attempt of each agent and external
  service. Node mutations still require a System or Security Administrator.

## [0.35.0] - 2026-10-01

### Changed

- Event GraphQL timestamps are now serialized with the RFC 3339 UTC `Z`
  suffix; equivalent inputs using the `+00:00` offset remain accepted.
- Bumped `review-database` dependency to 0.47.0. The new version renames
  several fields used internally by this crate: `Agent.node` and
  `ExternalService.node` are now `node_id`, `TrafficFilter.agent` is now
  `host_fqdn`, and `BlocklistKerberos.client_name` / `service_name` are
  now `cname` / `sname`.
- Event GraphQL `country` fields now return the country codes stored with the
  event record instead of resolving them at query time through the IP location
  database. `ZZ` means a lookup was attempted but returned no valid country,
  while `XX` means no lookup was performed because the store was opened without
  an IP location database.
- Event country filters and country-based aggregations now use the country codes
  stored with each event, so they no longer require an IP location database at
  query time. Country-based aggregations count each distinct country code stored
  in an event once, including codes from every originator and responder. The
  `ZZ` and `XX` placeholders are ordinary filter values and aggregation buckets.
- Category-based event aggregations now count previously omitted events without
  a category in a separate bucket. `U8EventCounter.values` changes from
  `[Int!]!` to `[Int]!`; the `null` value and its count share the same array
  index. This is a breaking schema change; clients must handle nullable
  category values.
- Changed the public `serve` function to accept
  `Option<Arc<ip2location::DB>>` instead of `Option<ip2location::DB>`. This is a
  breaking API change for callers that initialize the server.
- Changed the public `serve` function to take a `PackageDeployer` and a
  `HostOnboarder` after the `AgentManager`. This is a breaking API change for
  callers that initialize the server.
- Added the required `package_store` and `package_upload_max_bytes` fields to
  `ServerConfig`, which carry the receiver the package-upload route streams
  into and the maximum body size it accepts. This is a breaking API change for
  callers that build a `ServerConfig`.
- Added the `Forbidden` and `PayloadTooLarge` variants to the public `Error`
  enum, rendered as `403` and `413`. This is a breaking API change for callers
  that match on it exhaustively.
- Added the required `trust_manager` and `trust_generation_max_bytes` fields to
  `ServerConfig`, which carry the trust-generation receiver and the route's
  independent maximum body size. This is a breaking API change for callers
  that build a `ServerConfig`.
- Added the required `maintenance_gate` field to `ServerConfig`. This is a
  breaking API change for callers that build a `ServerConfig`.
- Added the `Conflict` variant to the public `Error` enum, rendered as `409`.
  This is a breaking API change for callers that match on it exhaustively.
- Added the required `capabilities` method to the public `AgentManager` trait,
  which returns the whole set of capability tags a host advertises. It has no
  default implementation, because a default would answer for a host the
  implementation never asked, so this is a breaking API change for callers that
  implement the trait.
- Renamed the corresponding GraphQL schema fields and arguments to match the
  upstream `review-database` field names:
  - `Agent.node` and `ExternalService.node` are now `nodeId`.
  - `TrafficFilter.agent` is now `hostFqdn`. The `agent` argument on the
    `insertTrafficFilterRules`, `updateTrafficFilterRules`,
    `clearTrafficFilterRules`, and `removeTrafficFilterRules` mutations is now
    `hostFqdn`, and the `agents` argument on the `trafficFilterList` query and
    the `applyTrafficFilterRules` mutation is now `hostFqdns`.
  - `BlocklistKerberos.clientName` / `serviceName` are now `cname` / `sname`.
- Renamed `startTime` / `endTime` on the `PortScan`, `MultiHostPortScan`,
  `ExternalDdos`, `FtpBruteForce`, `LdapBruteForce`, `RdpBruteForce`, and
  `RepeatedHttpSessions` GraphQL types to `firstEventStartTime` /
  `lastEventStartTime`. These fields are the session start times of the first
  and last raw events used for detection. This is a breaking schema change;
  clients must migrate to the new field names.
- Renamed `startTime` / `endTime` on `UnusualDestinationPattern` to
  `samplingWindowStartTime` / `samplingWindowEndTime`, the boundaries of the
  anomaly sampling window used for detection. This is a breaking schema
  change; clients must migrate to the new field names.
- `applyAgentConfig` now also applies the configuration of the node's Giganto
  (`DATA_STORE`) external services, by asking the `AgentManager` to apply each
  service's stored draft through `update_config` under the same lookup key an
  agent would have. A Giganto service with no draft is skipped as
  `NOT_CONFIGURED`; one with an empty draft is attempted. A failed attempt's
  `error` now includes the cause chain the manager reports.
- `removeCustomers` no longer refuses to remove a customer that a stored triage
  policy references.

### Added

- Added DCE/RPC as a supported raw event kind for packet-attribute triage
  policies.
- Added the `schema_sdl` example for generating `schema.graphql` SDL with the
  `auth-mtls` feature enabled. The example writes the schema to stdout so it
  can be redirected to a file, and the generated schema is committed as
  `schema.graphql` at the repository root so that a schema change shows up as a
  reviewable diff.
- Added the installed build state a host reports to the GraphQL read path.
  `Agent` and `ExternalService` now carry `instance`, `installedVersion`,
  `installedCommit`, `lifecycle`, `updateAvailable` and `updateCheckFailed`,
  and `ExternalService` also carries `boundAddrs`, the `(key, host:port)` pairs
  the instance is bound to. `updateAvailable` is inequality of build identity
  against the store's newest accepted build for the entry's package, so a
  hotfix carrying the same version and a different commit reports `true`;
  `updateCheckFailed` says that comparison could not be made, which a bare
  `false` would have been indistinguishable from being up to date. `lifecycle`
  is null for an entry whose kind no package deploys, which is what
  distinguishes it from a package-managed entry with nothing installed, and
  such an entry reports no installed identity whatever the record holds. The
  same fields are on `AgentSnapshot` and `ExternalServiceSnapshot`, so the
  state is readable through `nodeStatusList` as well as through `node` and
  `nodeList`.
- Added the `coreComponentList` query, which returns the core-component
  registry — one entry per `(component, host)` for `review`, `aice-web-next`,
  `roxyd` and `bootroot` — with the same install state and update check as the
  entries above. A row flagged `installerManaged`, which `bootroot` is, reports
  no available update because it is not updatable through this product. The
  query is open to system administrators only.
- Added the `PackageDeployer` and `HostOnboarder` traits to the `backend`
  module, alongside the existing `AgentManager`. `PackageDeployer` installs,
  updates, removes and reads packages on a host by package-id, covering agents,
  external services and core components alike; `HostOnboarder` lists the roxyd
  build each connected host runs and brings a new host under management with
  the build the operator confirms. An application embedding this crate
  implements both and passes them to `serve`.
- Added the `recommendBindAddrs(host, target)` GraphQL query, which returns the
  addresses to offer on an install form for the next instance of a module
  package on a host. It answers with `BindAddrProposals`, carrying one
  `BindAddrProposal` per listener with its listener key, transport and address,
  or with `HostOccupancyUnavailable` naming the host whose occupancy could not
  be read. A component with no listeners answers with an empty proposal list.
- Added a streaming upload route for signed packages at
  `POST /api/package/upload`, exported as `ingress::PACKAGE_UPLOAD_PATH`,
  together with the `PackageStoreReceiver` trait in the `backend` module that an
  embedding application implements to take the package into its build store.
  The route authenticates the caller through the same path as the GraphQL
  handler for the enabled feature, expands the caller's role into the
  package-ids it may write — a `SystemAdministrator` may
  write core and module packages, a `SecurityAdministrator` module packages
  only, and any other role is refused with `403` before a byte of the body is
  read — and forwards the body to the receiver chunk by chunk without ever
  holding it whole. A body that exceeds `ServerConfig`'s
  `package_upload_max_bytes` is cut off where the limit is crossed and answered
  `413`, while one of exactly that size is accepted;
  `DEFAULT_PACKAGE_UPLOAD_MAX_BYTES` is exported as the shipped default for
  that field. A successful upload answers `200` with the accepted build as
  `{"packageId", "version", "commit"}`.
- Added the system-administrator-only `POST /api/trust/generation` route for
  streaming signed release-trust generations to a new `TrustManager` backend,
  with an independently configured `trust_generation_max_bytes` request cap,
  typed activation failures and `DEFAULT_TRUST_GENERATION_MAX_BYTES` as the
  exported shipped default.
- Added the operation-attempt read surface, which reports what an install,
  update, remove or onboarding did rather than only what a host ended up
  with. The new `OperationAttempt` type carries the operation's id, action,
  phase, outcome, host, target, instance, resolved build identity, owed
  cleanup and its start and expiry instants; `operationAttempt(id)` looks one
  up by the idempotency key the client minted, so a client whose install
  response was lost can still ask what became of it, and
  `inFlightInstalls(host, target)` lists the installs still running for a
  pair, which have no service row to be read through. `Agent`,
  `ExternalService` and `CoreComponent` each carry `latestOperationAttempt`,
  the current attempt for that entry's own host, package and instance.
  Reading an operation is never looser than starting it: an onboarding, a
  core package and an unrecognised target are readable by system
  administrators alone, and a module package is customer-scoped to the host
  the row names.
- Added the `installService`, `updateService` and `removeService` GraphQL
  mutations, which install, update and remove a module package on a host and
  return the operation id to poll. All three are open to system and security
  administrators, are scoped to the caller's own customers, and accept only the
  five module package-ids. `installService` allocates, so it takes no
  `instance` and instead takes a client-minted `requestKey` that dedupes the
  operator's intent: a resubmission carrying the same request comes back as the
  same success with the same operation id, while one carrying a different
  request comes back as `RequestKeyReused`. `updateService` and `removeService`
  take the `instance` the read path renders, as the `StringNumber` scalar. Each
  mutation answers with a result union, so a refusal a client can act on —
  `PortAllocationConflict`, `HostPortOccupied`, `HostOccupancyUnavailable`,
  `RequestKeyReused`, `CleanupPending` or `RollbackUnsupported` — arrives as a
  typed member rather than as an error string. `onFailure` chooses between
  `ROLLBACK` and `HOLD` and defaults to `ROLLBACK`, and `buildSelector` names
  either a version or a commit. A `ROLLBACK` against a host that advertises no
  `rollback-supervisor` capability is refused as `RollbackUnsupported`, naming
  the host and the missing capability, rather than being quietly downgraded to
  a hold; the remedy is to resubmit with `HOLD`. The capability set is read on
  each such request, and a read that fails is an ordinary GraphQL error rather
  than a refusal. An install or an update never rides the configuration draft.
  `updateNodeDraft`, `applyNode`, `applyNodeDraft` and `removeNodes` refuse to
  delete an installed instance's row, change its kind, or change the hostname
  of the node that holds it, since such an instance is removed only with
  `removeService`.
- Added the system-administrator-only `updateCoreComponent` and `onboardHost`
  GraphQL mutations. Core updates accept the three product-managed core
  package-ids, carry the same `onFailure` policy and rollback capability gate
  as the module mutations, and return the operation id and deployment
  disposition, while onboarding takes the roxyd build (version and commit) the
  host joins with, and returns the operation id together with the one-time
  join token, command, granted expiry, the product namespace the host joins
  under and the SHA-256 of that build's roxyd executable.
- Added the system-administrator-only `runningRoxydBuilds` GraphQL query, which
  lists the roxyd build each connected host reports running, for the operator
  to choose the build a new host joins with.
- Added `maintenance::MaintenanceGate`. While an embedding application holds
  the gate closed, every GraphQL mutation is refused before it runs with the
  error code `MAINTENANCE`, answered over HTTP with status 503; queries and
  subscriptions still run. Closing the gate waits for the mutations already
  running to finish.

### Removed

- The `triagePolicyList` and `triagePolicy` queries and the
  `insertTriagePolicy`, `updateTriagePolicy`, and `removeTriagePolicies`
  mutations were removed, with the `TriagePolicy`, `TriagePolicyConnection`,
  `TriagePolicyEdge`, `TriagePolicyInput`, `PacketAttr`, `Confidence`, and
  `Response` types. `review-web` no longer manages triage policies; callers
  pass policies inline in the `triage` argument of `eventListWithTriage`.
- The `triageExclusionReasons` and `triageExclusionReason` queries and the
  `insertTriageExclusionReason`, `updateTriageExclusionReason`, and
  `removeTriageExclusionReasons` mutations were removed, with the
  `TriageExclusionReason`, `TriageExclusionReasonInput`, `ExclusionReason`,
  `IpAddressTriageExclusion`, `DomainTriageExclusion`,
  `HostnameTriageExclusion`, and `UriTriageExclusion` types. Callers pass
  exclusions inline in the `triage` argument of `eventListWithTriage`.
- The `eventTriageList` query and the `triagePolicies` field of
  `EventListFilterInput` were removed. `triagePolicies` was accepted by
  `eventList`, every `eventCountsBy*` query, and `eventFrequencySeries`; a
  request that still sends the field, even as `null`, is now rejected. Callers
  use `eventListWithTriage` with inline policies in its `triage` argument.

### Fixed

- Fixed Event GraphQL event lists, triage results, counts, pagination, and
  explicitly bounded frequency series that could omit or return events out of
  chronological order when their time range spans the Unix epoch. Event lists,
  triage results, and counts with no `start` now include pre-epoch events. An
  `end` value equal to the Unix epoch is accepted as an exclusive bound, while
  `before: "0"` and cursors at the signed-key limits now return the applicable
  events or an empty result instead of an error. An `end` at the lowest
  supported event timestamp returns an empty result.
- Event GraphQL queries now accept the Unix epoch as an exclusive `end`
  boundary and return an empty range for the lower `i64` nanosecond boundary.
- Triage exclusions whose IP address group mixes IPv4 and IPv6 entries no
  longer drop one address family when matching events.
- Stopped the library's `serve` function from selecting ring as the process-wide
  rustls crypto provider, allowing applications embedding `review-web` to choose
  their own provider. The `minireview` executable now selects ring during
  application startup instead.

## [0.34.0] - 2026-06-03

### Changed

- Renamed exported Rust lookup-key APIs to the `agent_lookup_key`
  terminology: `NetworksTargetAgentKeysPair` →
  `NetworksTargetAgentLookupKeysPair` (including `target_agent_lookup_keys()`),
  `agent_keys_by_customer_id` → `agent_lookup_keys_by_customer_id`, and
  `gen_agent_key` → `gen_agent_lookup_key`; added the public helper
  `agent_lookup_key_service_token`.
- Updated the `AgentManager` callback surface to match the rename:
  `send_agent_specific_{internal,allow,block}_networks` now accept
  `NetworksTargetAgentLookupKeysPair`, and `update_config` now uses
  `agent_lookup_key` terminology.
- Fixed mTLS multi-instance addressability so distinct agents on the same host
  remain routable by their full lookup key instead of collapsing to a single
  entry.

### Removed

- Removed the `topClustersByScore` GraphQL query and its supporting
  `ClusterScore` and `ClusterScoreSet` types. The resolver had been a stub
  returning empty result sets since `csv_indicator` is no longer populated
  upstream and the underlying scoring path is slated for removal. Callers
  should migrate to other clustering queries (for example, `topColumns` or
  `topMultimaps`).

## [0.33.0] - 2026-05-11

### Changed

- Replaced `agentKey` on the `customerSensorList` `Sensor` type with
  `nodeId: ID!`, and switched the result grain to one row per node. The shape
  is now `Sensor { customerId, nodeId, hostFqdn }`. Each `nodeId` is the
  parent node's database ID rendered as a string and is directly substitutable
  into `EventListFilterInput.sensors`. Pagination cursors now order by
  `hostFqdn` with `nodeId` as a tiebreak.
- Widened the role guard on `customerSensorList` to
  `SystemAdministrator | SecurityAdministrator | SecurityManager |
  SecurityMonitor` so Detection-side BFF callers can populate a sensor
  selector without falling back to `nodeList`. Customer-scope enforcement on
  the `customerIds` argument is unchanged.
- Tightened `eventList(filter: { sensors: [...] })` to enforce the caller's
  customer scope on the explicit-sensors path. Supplying a `nodeId` whose
  owning customer falls outside the caller's accessible scope now returns a
  `Forbidden` authorization error instead of leaking events for that node's
  hostname. Unscoped (administrator) callers retain full access. The
  implicit (no-`sensors`) path is unchanged.

## [0.32.0] - 2026-05-10

### Added

- Added `event(id: ID!): Event` GraphQL query for single-event lookup by an
  opaque identifier, intended for stable URL-addressable references to a
  detection event. Each `Event` now exposes an `id` field derived from the
  event's existing storage key. The new resolver applies the same role guard
  as `eventList`
  (`SystemAdministrator | SecurityAdministrator | SecurityManager |
  SecurityMonitor`) and the same customer/sensor access restrictions, so a
  single-record lookup cannot bypass tenant scoping. The encoding of `id`
  is opaque; consumers must not parse it. IDs are stable for as long as the
  event is retained under the current storage key format — retention drop
  or a future key-format migration may invalidate them.
- Added `eventListWithTriage` GraphQL query that returns events passing the
  standard filter regardless of policy match, with optional inline triage
  scoring and exclusions. The new resolver supports two caller patterns:
  the interactive/corpus B trigger path that supplies the `triage` argument
  with inline `policies` and/or `exclusions`, and the cadence corpus A fill
  path that calls with `triage = null`. Events that score nothing keep
  `triageScores: null` and remain in the connection. Inline exclusions cut
  events from the connection and from `totalCount`. Cursor pagination
  matches `eventList` semantics, and `first + 1` / `last + 1` accounting is
  performed on surviving (post-exclusion) events. Accepts the new input
  types `EventStandardFilterInput`, `EventTriageInput`,
  `EventTriagePolicyInput`, and `EventTriageExclusionInput`. Callable by
  `SystemAdministrator | SecurityAdministrator | SecurityManager |
  SecurityMonitor`.
- Added `customerSensorList` GraphQL query that returns the deployed sensors
  (sensor agents whose `config` is set) on nodes the caller can access. Each
  entry exposes `customerId`, `agentKey`, and `hostFqdn`. Non-admin users only
  see sensors of their accessible customers; passing a `customerIds` value
  containing an inaccessible customer returns an authorization error. Works
  under both `auth-jwt` and `auth-mtls` features.
- Added `applyNodeDraft` and `applyAgentConfig` GraphQL mutations that split
  the database-promotion and agent-notification concerns currently bundled in
  `applyNode`. `applyNodeDraft(id: ID!, node: NodeInput!): Node!` performs the
  database work (delegated to the atomic node update in `review-database`) and
  broadcasts customer-specific networks when `profile.customer_id` changes; it
  does not send agent-config notifications and preserves a no-op short-circuit
  that returns the current DB `Node`. `applyAgentConfig(nodeId: ID!,
  agentKeys: [String!]): ApplyAgentConfigOutput!` reads the node's current DB
  state and, for each agent in the target set, attempts a notify when the
  agent's current `config` is `Some(non-empty)`, skipping with reason
  `DIRECT_SETUP` when `config` is `Some("")` and `NOT_CONFIGURED` when
  `config` is `None`. Per-agent notify failures are reported in `attempts`
  rather than only logged. `agentKeys` is tri-valued: absent or null targets
  every agent, an empty array targets none, and a non-empty array targets
  exactly the listed subset (rejected on duplicates or keys that do not belong
  to the node). Output ordering follows the supplied `agentKeys` when
  provided, otherwise the node's stored agent order. Hostname-unavailable is
  a structural error rather than a silent skip. The existing `applyNode`
  mutation is preserved unchanged for backwards compatibility. Both new
  mutations enforce the same role guards and customer scoping as `applyNode`.
- Added `accountLockoutPolicy` GraphQL query and
  `updateAccountLockoutPolicy` mutation for administering account lockout and
  suspension thresholds. The policy exposes three admin-configurable settings:
  `maxFailedAttemptsTempLock` (failed sign-in attempts before a temporary
  lock), `tempLockDurationSeconds` (temporary lock duration), and
  `maxFailedAttemptsSuspend` (failed sign-in attempts before the account is
  suspended). The query is available to `SystemAdministrator` and
  `SecurityAdministrator`; only `SystemAdministrator` may update the policy.
  Values default to 5 attempts, 1800 seconds, and 10 attempts when unset.
  `updateAccountLockoutPolicy` enforces minimums of 3 attempts for both
  thresholds and 60 seconds for the temporary lock duration to prevent
  policies that effectively disable lockout protection or trigger immediate
  lock/suspension on a single mistyped password.

### Changed

- Renamed the `id` field on the `BlocklistRadius` GraphQL type to `packetId`.
  The new `Event.id` interface field claims `id` for the opaque event
  identifier, so the existing RADIUS packet identifier had to be moved to
  avoid a name collision. Clients reading the RADIUS packet identifier from
  `BlocklistRadius` must update to the new field name.
- `Confidence.threatCategory` and `ConfidenceInput.threatCategory` are now
  nullable (`ThreatCategory` -> `Option<ThreatCategory>`) following the
  underlying `review-database` change that made `Confidence::threat_category`
  optional.
- Account lockout thresholds are now read from the configurable policy
  instead of being hard-coded at 5 attempts / 30 minutes. Accounts other
  than `SystemAdministrator` are suspended once failed attempts reach the
  suspension threshold; `SystemAdministrator` accounts remain subject to
  temporary locks but are exempt from suspension. A successful sign-in
  resets the failed-attempt counter, while expiring a temporary lock no
  longer clears it, so persistent failures can still reach the suspension
  threshold.
- `comprehensiveUserList` now reports `isLocked` based on the account's
  current temporary-lock expiry and `isSuspended` from the account's
  suspension state, rather than deriving both from a single flag.
- Scoped `REVIEW_WEB_DISABLE_LOCAL_AUTH_BYPASS` and the `is_local`
  loopback-bypass plumbing to the `auth-jwt` build only. Under `auth-mtls`
  the env var is now a no-op; loopback callers are subject to the same
  mTLS peer-cert + JWT validation as any other peer. Operators who set
  this env as a workaround can drop it after upgrade. `auth-jwt`
  semantics are unchanged.
- Bumped `review-database` dependency to 0.45.0, which makes node
  `Table::update` fully atomic across the Node, Agent, and ExternalService
  tables and changes its return type from `Result<()>` to `Result<Node>`.
  No GraphQL contract changes.
- `applyNode`'s internal implementation now consumes the post-update `Node`
  returned by the atomic `Table::update`, so the resolver no longer performs
  a separate read-back to obtain hostname for the agent-notify step. The
  GraphQL response shape and observable behavior of `applyNode` remain
  unchanged.

## [0.31.0] - 2026-04-18

### Added

- Added `options` field to the `BlocklistDhcp` GraphQL type,
  exposing DHCP option entries as a list of `DhcpOption` objects
  with `code` (Int) and `value` (raw byte array) fields.
- Added `customerId` field to the `AllowNetwork` and `BlockNetwork`
  GraphQL object types so each list item explicitly indicates its
  owner customer.
- Added customer scoping enforcement to allow/block network GraphQL APIs.
  Non-admin users are now restricted to their own customers for all
  operations: `allowNetworkList`, `blockNetworkList`, `insertAllowNetwork`,
  `insertBlockNetwork`, `updateAllowNetwork`, `updateBlockNetwork`,
  `removeAllowNetworks`, and `removeBlockNetworks`. Remove operations
  validate scope for all targets before performing any deletion. Works
  under both `auth-jwt` and `auth-mtls` features.
- Added `MtlsIdentity` struct and `MtlsAuthenticator` trait to `auth::mtls`
  for dependency-inversion: the trait is defined in `review-web` and
  implementations are injected from external crates (e.g. `review`).
  `MtlsIdentity` represents the parsed DNS SAN fields (`instance`, `service`,
  `host`, `domain`) extracted from a client certificate. (auth-mtls)
- Added `authenticator` field of type `Arc<dyn MtlsAuthenticator>` to
  `ServerConfig`. (auth-mtls)
- Added `get_sampling_policies` function to return a list of sampling
  policies for a given customer. The join key is `NodeProfile.hostname`
  (which is what `SamplingPolicy.node` stores), so policies whose
  hostname does not map to a node with a profile are skipped. Policies
  with `node == None` are treated as shared/global and returned to
  every customer.
- Added customer scoping to `TriageResponse` GraphQL resolvers. Non-admin
  users can now only access triage responses whose sensor hostname maps to a
  node belonging to one of their accessible customers. Affected APIs:
  `triageResponse`, `triageResponseList`, `insertTriageResponse`,
  `updateTriageResponse`, `removeTriageResponses`.

### Changed

- Replaced the local `ThreatLevel` enum with `review-database`'s
  `ThreatLevel`, adding `VeryLow` and `VeryHigh` variants to the
  GraphQL schema. Event `level` resolvers now delegate to the
  database crate instead of returning hardcoded values.
- The `levels` field in `EventListFilterInput` now accepts
  `ThreatLevel` enum values instead of raw integers, preventing
  invalid values at the GraphQL layer.
- The `eventCountsByLevel` query now returns `ThreatLevel` values
  instead of `u8`.
- Updated GraphQL network APIs to match `review-database` `0.44` schema changes
  (Network no longer stores `customer_ids`).
  - Affected GraphQL APIs: `insertNetwork`, `updateNetwork`, `Network.customerList`.
  - Removed `customerIds` from `insertNetwork` arguments and
    `NetworkUpdateInput`.
  - Removed `customerList` field from `Network`.
- Updated network tag GraphQL APIs to use customer-scoped tag sets.
  - Affected GraphQL APIs: `networkTagList`, `insertNetworkTag`,
    `removeNetworkTag`, `updateNetworkTag`.
  - Added required `customerId` to `insertNetworkTag`, `removeNetworkTag`,
    and `updateNetworkTag`.
  - `networkTagList` now returns all tags for `SystemAdministrator` when
    `customerId` is omitted, and returns customer-scoped tags when
    `customerId` is provided.
- Restricted backup/restore GraphQL queries and mutations to
  SystemAdministrator, denying SecurityAdministrator access.
- `allowNetworkList` and `blockNetworkList` GraphQL queries now accept
  `customerIds: [ID]` (multiple customer IDs) instead of the previous
  `customerId: ID`. The input list is deduplicated and sorted by ID
  for deterministic ordering and pagination. Omitting `customerIds`
  still returns results for all accessible customers.
- Restricted `updateNetwork` and `removeNetworks` GraphQL mutations
  to `SystemAdministrator` only. `insertNetwork`, `networkList`, and
  `network(id)` guards remain unchanged.
- Enforced customer scoping for Network and NetworkTag GraphQL APIs.
  - `insertNetwork`: scoped `SecurityAdministrator` and `SecurityManager`
    can only insert when every referenced tag belongs to an in-scope
    customer. `tagIds: []` remains allowed. `SecurityMonitor` is forbidden.
  - `networkTagList(customerId: X)`: returns `Forbidden` when `X` is out
    of scope for non-admin callers.
  - `insertNetworkTag`, `updateNetworkTag`, `removeNetworkTag`: return
    `Forbidden` when the `customerId` is out of scope for non-admin callers.
  - `networkList` and `network(id)` remain globally readable for all
    allowed roles.
- Enforced customer scoping for `TriagePolicy` GraphQL APIs so scoped
  security administrators can only read and mutate global policies and
  policies for customers they belong to.
- Enforced customer scoping for `TriagePolicy` GraphQL APIs. Scoped
  security administrators can read and list shared and in-scope
  customer-owned policies, but can only mutate customer-owned policies
  within their customer scope. Shared policies remain system-managed and
  are read-only for scoped users.
- Restricted `removeEventTag` and `updateEventTag` GraphQL mutations to
  `SystemAdministrator`.
- `graphql_handler` and `graphql_ws_handler` now delegate certificate
  validation to `authenticator.authenticate()` rather than the previously
  internal `validate_client_cert()`, making the validation policy replaceable
  at runtime. (auth-mtls)
- Unified all `cluster_id` and `model_id` types to `u32` across the codebase,
  replacing previous uses of `i32`, `String`, and `usize`. This change aligns
  with the corresponding type unification in `review-database`.
- Enforced customer scoping for Node GraphQL operations for non-admin users.
  Affected APIs: `node`, `nodeList`, `nodeStatusList`, `insertNode`,
  `updateNodeDraft`, `removeNodes`, `applyNode`, `nodeReboot`,
  `nodeShutdown`. Administrators (`customer_ids = None`) retain full access.
- Updated `backupConfig` GraphQL query and `updateBackupConfig` mutation to
  align with the new `review-database` `BackupConfig` ownership and storage
  design. `backupConfig` now returns `null` when no backup configuration has
  been initialized (previously returned a default object). Clients should
  handle a `null` response and call `initBackupConfig` before updating.
- Updated `BlocklistDceRpc` GraphQL type to match the new
  `review-database` DCE/RPC event schema. Removed legacy fields
  (`rtt`, `namedPipe`, `endpoint`, `operation`) and added
  `context: [DceRpcContext!]!` and `request: [String!]!`.
- `updateCustomer` mutation now validates for duplicate network names, matching
  the existing validation in `insertCustomer`.

### Fixed

- `nodeReboot` and `nodeShutdown` now update the `storedStatus`
  of all agents on the target node to `Unknown` after the
  operation completes successfully.
- Refactored GraphQL root `MergedObject` groups (Query/Mutation) into smaller
  units to mitigate `queries overflow the depth limit` on Rust 1.94.0+, likely
  triggered by increased type-layout query depth after `ManuallyDrop<T>` began
  wrapping `T` with `MaybeDangling<T>`; no schema or response behavior changes.

### Removed

- Removed `validate_client_cert()` and `has_service_name()` from `auth::mtls`.
  Callers that relied on these functions should implement `MtlsAuthenticator`
  instead. (auth-mtls)

## [0.30.1] - 2026-01-31

### Added

- Added mTLS authentication feature, including mutual TLS validation for client
  connections and context JWT checks for authenticated requests. This entry
  corrects a missing note from 0.30.0; the functionality is unchanged from
  0.30.0 and only the CHANGELOG is updated.

## [0.30.0] - 2026-01-29

### Added

- Added SecurityAdministrator access to data source mutations.
- Added GraphQL API for managing `BackupConfig` settings:
  - `backupConfig` query: Retrieves the current backup configuration. Returns
    default values (backup every 1 day at 23:59:59 UTC, keeping 5 backups) if
    no configuration is stored. Accessible to SystemAdministrator and
    SecurityAdministrator roles.
  - `setBackupConfig` mutation: Creates or overwrites the backup configuration.
    Requires SystemAdministrator or SecurityAdministrator role.
  - `updateBackupConfig` mutation: Updates the existing backup configuration
    using optimistic concurrency control. Requires SystemAdministrator or
    SecurityAdministrator role.
  - All mutations validate input: `backupDuration` and `numOfBackupsToKeep`
    must be >= 1, and `backupTime` must be in valid HH:MM:SS format.
- Added `unlockAccount` GraphQL mutation for system administrators to manually
  unlock user accounts that are locked due to failed login attempts. This
  allows administrators to reactivate locked accounts without waiting for the
  automatic lockout period to expire.
- Added `unsuspendAccount` GraphQL mutation for system administrators to manually
  unsuspend user accounts. This provides the foundation for account suspension
  management functionality.
- Added `graphql::customer_access` module with customer-scoping helpers for
  GraphQL authorization. Provides membership checks and customer scoping
  utilities for use in GraphQL resolvers.

### Changed

- Changed the return type of all GraphQL `totalCount` fields from integer types
  to `StringNumber` to prevent potential overflow when casting large counts to
  GraphQL's Int type (i32).
- The `trustedDomainList` GraphQL API endpoint now exposes a `totalCount` field
  that returns the total number of trusted domains in the database as a
  `StringNumber<usize>`. This prevents potential overflow issues with GraphQL's
  `Int` type by encoding the count as a string.
- Updated the `serve` function signature to use `Arc<std::sync::RwLock<Store>>`
  instead of `Arc<tokio::sync::RwLock<Store>>`, following the removal of the
  `tokio` dependency from the `review-database` crate.
- Aligned triage GraphQL with the updated review-database schema:
  - Added CRUD GraphQL for `TriageExclusionReason` backed by the RocksDB
    `triage_exclusion_map`.
  - Triage policies now take `triageExclusionId` and optional `customerId`;
    `triagePolicyList` supports `customerId` filtering (matching or global
    policies), and `totalCount` follows the same rule.
  - Event filters resolve triage exclusion IDs through the RocksDB map to build
    `TriagePolicyInput` before calling `EventFilter::new`, keeping triage
    application consistent with the new model.
  - Added validation to prevent deleting customers or triage exclusion reasons
    when referenced by triage policies.
- Renamed GraphQL APIs to reflect the renamed `tidb` to `labelDb` change in
  review-database.
  - Replaced the `tidb` schema module with `label_db`.
  - Affected GraphQL APIs: `labelDb`, `labelDbList`, `labelDbRule`,
    `insertLabelDb`, `updateLabelDb`, `removeLabelDb`.
- `AllowNetwork` and `BlockNetwork` GraphQL APIs now require `customer_id` for
  all operations (insert, update, list).
  - Affected GraphQL APIs: `insertAllowNetwork`, `updateAllowNetwork`,
    `allowNetworkList`, `insertBlockNetwork`, `updateBlockNetwork`,
    `blockNetworkList`.
- Modified `AllowNetwork` and `BlockNetwork` operations to transmit networks
  only to the semi-supervised engines belonging to the affected customer,
  replacing the previous global broadcast behavior.
  - Renamed the `broadcast_[allow/block]_networks` method of `AgentManager` trait
    to `send_agent_specific_[allow/block]_networks` as the functionality of
    `broadcast_[allow/block]_networks` changes from broadcast to fine-targeting
    nodes and agents using agent keys and hostnames to send.
  - Changed the argument type of the `send_agent_specific_[allow/block]_networks`
    method from `HostNetworkGroup` to `NetworksTargetAgentKeysPair` array. This
    change will allow the Manager Server that implements
    `send_agent_specific_[allow/block]_networks` to provide the allow/block
    networks corresponding to the agent information of the Semi-supervised Engine.
  - Added validation to prevent deleting customers when referenced by allow/block
    networks.
- **BREAKING**: Unified event structure field names across all GraphQL APIs to
  use `orig_addr`/`orig_port` and `resp_addr`/`resp_port` terminology instead
  of `src_addr`/`src_port` and `dst_addr`/`dst_port`. This change standardizes
  the naming convention with the originator/responder pattern used in network
  event analysis. The following field renamings apply:
  - `srcAddr` → `origAddr`
  - `srcPort` → `origPort`
  - `srcAddrs` → `origAddrs`
  - `srcCountry` → `origCountry`
  - `srcCustomer` → `origCustomer`
  - `srcNetwork` → `origNetwork`
  - `srcCountries` → `origCountries`
  - `srcCustomers` → `origCustomers`
  - `dstAddr` → `respAddr`
  - `dstPort` → `respPort`
  - `dstAddrs` → `respAddrs`
  - `dstPorts` → `respPorts`
  - `dstCountry` → `respCountry`
  - `dstCustomer` → `respCustomer`
  - `dstNetwork` → `respNetwork`
  - `dstCountries` → `respCountries`
  - `dstCustomers` → `respCustomers`
- Updated event struct terminologies to align with the unified event structure.
- Updated `LockyRansomware` event threat level from `Medium` to `High` to match
  the definition in review-database.
- Updated `LdapPlainText` event threat level from `Low` to `Medium`.

### Fixed

- IP location resolvers now coerce `(0.0, 0.0)` from ip2location to `None`
  when mapping into our `IpLocation` struct, so private/unresolved IPs are not
  treated as real coordinates.

## [0.29.4] - 2025-12-11

### Changed

- Updated review-database dependency to version 0.42.4, since 0.42.3 is yanked.

## [0.29.3] - 2025-12-10

### Changed

- Updated review-database dependency to version 0.42.3, since 0.42.2 is yanked.

## [0.29.2] - 2025-12-08

### Changed

- Updated review-database dependency to version 0.42.2, since 0.42.1 is yanked.

## [0.29.1] - 2025-12-04

### Changed

- Updated review-database dependency to version 0.42.1, since 0.42.0 is yanked.

## [0.29.0] - 2025-12-03

### Added

- Added `eventTriageList` GraphQL query to retrieve detection events sorted by
  triage policy score in descending order. This API accepts filter criteria
  (including time ranges and triage policies) and an optional count parameter
  (defaulting to 100). Events are sorted by their highest triage score, with
  secondary priority given to event type when scores are equal (`HttpThreat`
  without cluster ID has highest priority, followed by `DnsCovertChannel`,
  `DomainGenerationAlgorithm`, `LockyRansomware`, `HttpThreat` with cluster ID,
  and other events). Only events with triage scores are included in the results.
  This enables prioritizing analysis of potentially high-risk events.
- Exposed `start_time` field in GraphQL APIs for all detection event types,
  reflecting the corresponding updates in review-database. Event types that
  already had `start_time` (`RdpBruteForce`, `LdapBruteForce`, `FtpBruteForce`,
  `RepeatedHttpSessions`, `PortScan`, `MultiHostPortScan`, `ExternalDdos`) are
  unchanged. With this update, the `time` field now represents when the event
  was generated, while `start_time` indicates when the event actually began.
- Added session information fields to GraphQL APIs for all single-raw event-based
  detection event types. The new fields include `duration` (session duration in
  nanoseconds), `orig_pkts` (packets sent by source), `resp_pkts` (packets
  received by destination), `orig_l2_bytes` (layer 2 bytes sent by source),
  and `resp_l2_bytes` (layer 2 bytes received by destination). These fields
  provide detailed network session metrics for protocol-level detection events.
- Added `backups` GraphQL query for listing RocksDB backups. Returns backup
  information including id, timestamp, and size, sorted by timestamp in
  descending order (latest first) without pagination. Available to System and
  Security Administrators for backup management and restore point selection.
- Added `restoreFromBackup` GraphQL mutation to restore RocksDB from a
  specific backup ID. This enables point-in-time recovery and operational
  workflows for database restoration.
- Added support for confidence operator filtering in the detection GraphQL API.
  The `EventListFilterInput` and `FilterInput` now accept `confidenceMin` and
  `confidenceMax` fields for range-based filtering, replacing the single
  `confidence` field. Filter insert/replace/list mutations correctly handle and
  round-trip the expanded confidence data.
- Added GraphQL support for new blocklist detection events (`BlocklistRadius`
  and `BlocklistMalformedDns`) in both `eventList` and `eventStream` queries.
  Each event exposes the standard flow metadata (addresses, ports, protocol,
  timestamps) along with its protocol-specific fields for detailed RADIUS and
  DNS anomaly analysis.
- Added GraphQL support for the `UnusualDestinationPattern` detection event
  in both `eventList` and `eventStream` queries. This event detects unusual
  patterns of connections to multiple destination IP addresses, exposing
  fields such as destination IPs, connection count, statistical measures
  (expected mean, standard deviation, z-score), confidence, category,
  and triage scores.

### Changed

- Removed the `db: Database` parameter from the `serve()` function. Cluster
  loading operations now use the RocksDB-based `Store` instead of the
  PostgreSQL-based `Database`. Callers of `serve()` no longer need to provide
  a `Database` instance.
- Implemented forced password change for users whose passwords are reset by a
  system administrator via `resetAdminPassword` or `updateAccount` GraphQL APIs.
- Unified the `start_time` field type to `DateTime<Utc>` across all detection
  event types in GraphQL APIs. Previously, some blocklist events returned
  `start_time` as a numeric timestamp, while others used `DateTime<Utc>`. All
  detection events now consistently return `start_time` as `DateTime<Utc>` for
  better type safety and interoperability.
- Converted GraphQL `Event` type from Union to Interface. The `Event` type now
  exposes six common fields directly (`time`, `sensor`, `confidence`,
  `category`, `level`, `triageScores`) without requiring inline fragments.
  Existing queries using inline fragments remain compatible, while new queries
  can access common fields directly. Type-specific fields like `learningMethod`
  remain on individual event types.
- Updated authentication endpoints (`signIn`, `signInWithNewPassword`, and
  `refreshToken`) to return dual JWT tokens: `reviewToken` for REview
  authentication and `aimerToken` for Aimer integration. The `aimerToken` uses
  RS256 signing with REview's private key and includes the hostname as the
  `kid` header claim for certificate-based validation.
- Migrated cluster and model data storage from PostgreSQL-based `Database` to
  RocksDB-based `Table`.
  - Updated `Cluster` struct: removed the `name` field
  - Breaking changes to GraphQL APIs: `clusters`, `update_cluster`.
- The String type for `cluster_id` is no longer used as the cluster key. it is
  now identified by a numeric cluster ID combined with the model ID.
- Removed the `Unknown` variant from the `ThreatCategory` enum, following its
  removal from `review_database::EventCategory`.
  - As a result, event-related GraphQL APIs that expose the `category` field
    using `ThreatCategory` now return `Option<ThreatCategory>`. Events with an
    unspecified category will return `None`, while known categories will be
    wrapped in `Some`.
  - Updated the `EventListFilterInput` GraphQL input type to support filtering
    for events with unspecified categories. The `categories` field now accepts
    `None` values within its list, allowing queries to explicitly match events
    without a defined category.
- Updated GraphQL response structures for FTP-related events (`FtpPlainText`,
  `BlocklistFtp`) to reflect changes in review-database. These now expose a
  `commands: Vec<FtpCommand>` field containing full session command and response
   details.
- Updated the triage policy-related GraphQL APIs to align with breaking changes
  in the `review-database`. The previously used `Ti` struct has been replaced
  with the `TriageExclusionReason` enum, affecting the `tiDb` field in
  `triagePolicy` and related mutations. This change ensures compatibility with
  the updated database schema for handling threat intelligence exclusions.
- Updated chrono to 0.4.42 to match the version used in review-database and fix
  build errors caused by version mismatch.
- Updated method calls to use `u32` for `model_id` and `cluster_id`, following
  their type change from `i32` to `u32` in the RocksDB storage layer.
- Changed the `expirationTime` GraphQL query to return `StringNumber<u32>` instead
  of `i64`. The response format changes from an integer to a string-encoded number
  (e.g., `12` becomes `"12"`) to prevent overflow issues with GraphQL's `Int` type
  while maintaining the correct underlying `u32` data type for the account expiry
  period in seconds.

### Removed

- Removed `end_time` from single-raw event-based detection events, in alignment
  with recent changes in review-database where the `end_time` field was removed.
  This is because the combination of `start_time` and `duration` sufficiently
  represents the event's time range, making `end_time` redundant.

### Fixed

- Fixed `FtpPlainText` threat level to Medium to match `review-database`.

## [0.28.0] - 2025-09-30

### Added

- Added `TorConnectionConn` event detection for connection-level Tor network
  monitoring. This extends existing Tor detection capabilities beyond HTTP
  connections to include all connection types.
- Added `comprehensiveUserList` GraphQL query for system administrators to
  fetch all user accounts with security status information including account
  lock/suspension status, creation time, last signin time, and access restrictions.
- Added `removeAccountsExact` GraphQL mutation for removing accounts using exact
  username matching without normalization. This provides backward compatibility
  for accounts created before strict username validation was enforced.
- Implemented account lockout functionality for failed login attempts. Accounts
  are locked for 30 minutes after 5 consecutive failed login attempts to prevent
  brute force attacks.
- Added `confidence` and `kind` field to `tidbRule` GraphQL API.
- Implemented comprehensive logging for `TriageResponse` operations with detailed
  audit logs for all insert, update, remove, and retrieve operations on triage responses.
- Added `sensor` field to GraphQL objects for detection events based on
  multiple raw events (`PortScan`, `MultiHostPortScan`, `ExternalDdos`,
  `RdpBruteForce`, `FtpBruteForce`, `LdapBruteForce`).
- Added `start_time` and `end_time` fields to GraphQL objects for `RepeatedHttpSessions`.

### Changed

- Consolidated HTTP event fields for better consistency. The `orig_mime_types`
  and `resp_mime_types` fields are now unified into a single `mime_types` field.
  The `orig_filenames` and `resp_filenames` fields are consolidated into
  `filenames`. The `post_body` field is renamed to `body`.
- Restricted account creation and deletion permissions to System Administrators
  only. The `insertAccount`, `removeAccounts`, and `removeAccountsExact`
  GraphQL mutations now require the `SystemAdministrator` role instead of
  allowing both `SystemAdministrator` and `SecurityAdministrator` roles. This
  enhances system security by enforcing stricter role-based access control
  for sensitive account management operations.
- Bumped Roxy version to 0.5.0 with updated `ResourceUsage` struct field names.
  The `total_disk_space` field is now calculated as `disk_used_bytes` +
  `disk_available_bytes`, and `used_disk_space` is now accessed as
  `disk_used_bytes`.
- Added safeguards to the `updateAccount` GraphQL mutation to prevent system administrators
  from demoting themselves and to block other roles from promoting themselves to
  system administrator.
- Updated the `removeAccounts` GraphQL mutation to prevent users from removing
  their own accounts.
- Enhanced `signedInAccountList` GraphQL API to include customer IDs in the `SignedInAccount`
  type.
- Updated `myAccount` GraphQL API to return the new `MyAccount` type instead of
  `Account`. The `MyAccount` type adds an `expire_times` field, which provides JWT
  expiration times for all active sessions of the current user.
- Changed the return type of the `removeTrustedUserAgents` GraphQL API from
  `bool` to `Vec<String>`. The API now returns a list of removed user agents when
  all input agents are successfully deleted, or an error message if any agents
  could not be removed. Even in case of an error, `apply_allow_networks` is called
  to apply the removed agents.
- Updated `removeAccounts` GraphQL mutation to use proper username validation
  and normalization (same as account creation), ensuring consistent handling
  of usernames across all account operations.
- Improved max parallel sessions logic in the `signIn` and `signInWithNewPassword`
  APIs to exclude expired JWTs when evaluating active sessions.
  - Now, only unexpired JWT tokens are considered when checking session limits,
    made possible by disabling the `Validation.validate_exp` option in
    `decode_token`. This change allows decoding of expired tokens—a behavior
    previously blocked by the `jsonwebtoken` crate's default expiration
    check—and ensures that `validate_max_parallel_sessions` accurately counts
    only valid, unexpired tokens.
- Migrated from PostgreSQL-based `Database` API to RocksDB-based `Table` API.
  The review-database crate has been updated to fetch `ColumnStats` and
  `CsvColumnExtra` from RocksDB instead of PostgreSQL. With the corresponding
  RocksDB-based methods now available, existing APIs that previously relied on
  PostgreSQL have been modified to use the RocksDB-based implementations instead.
  The following methods were replaced with their RocksDB-based equivalents:
  - `get_top_columns_of_model`, `get_top_multimaps_of_model`,
    `count_rounds_by_cluster`, `load_rounds_by_cluster`,
    `get_column_types_of_model`, `get_top_ip_addresses_of_cluster`,
    `get_top_ip_addresses_of_model`
- Updated GraphQL APIs to reflect the addition of the `PeriodForSearch` field in
  the `Filter` structure from review-database.
  - Defined GraphQL input types `PeriodForSearchInput`, `PeriodInput` and output
    types `PeriodForSearch`, `CustomPeriod`.
  - Affected GraphQL APIs: `insertFilter`, `replaceFilter`, `filterList`, `filter`.
- Updated GraphQL APIs to reflect the addition of the `confidence` field in
  the semi-supervised generated event structure from review-database.
  - Affected GraphQL APIs: `eventList`, `eventStream`.
- Renamed a time-related GraphQL field from `session_end_time`, `duration` to
  `end_time` to reflect a database update.
  - Affected event kinds: `BlocklistConn`, `TorConnectionConn`,`LockyRansomware`,
  `DnsCovertChannel`, `TorConnection`
- Migrated from PostgreSQL-based `Database` API to RocksDB-based `Table` API.
  The review-database crate has been updated to fetch `TimeSeries`from RocksDB
  instead of PostgreSQL. The following methods were replaced with their
  RocksDB-based equivalents:
  - `get_time_range_of_model`, `get_top_time_series_of_model`,
    `get_top_time_series_of_cluster`.

### Fixed

- Improved customer removal to prevent stale references in account and node
  tables. The process now checks for existing references in accounts or nodes
  and returns an error if any are found.

### Security

- Added support for client certificate authentication when communicating with
  all proxied servers. Review Web now presents client certificates for
  mutual TLS authentication when `client_cert` and `client_key` configuration
  options are provided.

## [0.27.0] - 2025-07-15

### Added

- Added `confidence` field to most Blocklist GraphQL objects for consistency
  with `BlocklistTls`. The field provides confidence scores for security
  detections across different protocol blocklists.
- Added `level` field to 27 detection event types that previously lacked
  ThreatLevel values. All blocklist and brute force events return Medium
  threat level, while plain text events return Low threat level.

### Changed

- Updated review-database to 0.39.0.
- The `updateAccount` GraphQL mutation's `password` parameter type has been
  changed from `Option<UpdatePassword>` to `Option<String>`. The mutation now
  accepts the new password directly without requiring the old password, as
  SystemAdministrators do not have access to users' current passwords.
- Modified the GraphQL API to prevent additional System administrator accounts
  from being created during insert/update.

### Fixed

- Fixed external service removal in `applyNode` mutation. When an external
  service's draft is set to `null`, the service is now properly removed from
  the node during application.

## [0.26.0] - 2025-06-25

### Added

- Introduced `myAccount` GraphQL API, which allows users of all roles to query
  their own account information.
- Enhanced `signedInAccountList` GraphQL API to include additional account
  details (`name`, `department`, `role`) in the `SignedInAccount` type, providing
  richer information about currently signed-in users.
- Added `updateMyAccount` GraphQL mutation that allows authenticated users to
  update their own account information including password, name, department,
  language, and theme settings. This enables user self-service account
  management for all user roles.
- Added username validation and normalization with the following rules:
  - No whitespace allowed
  - Only lowercase English letters, digits, and special characters
    (`.`, `-`, `_`) are allowed
  - No consecutive special characters or special characters at the end
  - Must start with a lowercase English letter
  - Length must be 3-30 characters
  - Uppercase letters are automatically converted to lowercase
- Added `level` and `learningMethod` fields to all detected event types:
  - Threat level: `HttpThreat` events return `LOW`, all others return `MEDIUM`
  - Learning method: `HttpThreat`, `NetworkThreat`, `WindowsThreat`, and
    `ExtraThreat` events return `UNSUPERVISED`, all others return
    `SEMI_SUPERVISED`
- Added `forceSignOut` GraphQL mutation to allow system administrators and
  security administrators to forcefully terminate all active sessions for any
  user, enhancing security management capabilities.

### Changed

- Restricted `updateAccount` GraphQL mutation access to `SystemAdministrator`
  role only for enhanced security. Previously accessible to both
  `SystemAdministrator` and `SecurityAdministrator` roles.
- Fixed the event stream query iterator performance issue by implementing
  dynamic advancement of stuck event time variables. Added
  `event_stuck_check_interval` parameter to `eventStream` to configure the
  check interval (defaults to 5 minutes). This prevents the iterator from
  getting stuck on old timestamps when certain event types become inactive
  for extended periods.
- Renamed GraphQL field `lastTime` to `endTime` in all event types to better
  reflect its semantic meaning. This affects all event objects in the GraphQL
  schema, including but not limited to `PortScan`, `MultiHostPortScan`,
  `ExternalDdos`, `BlocklistConn`, `BlocklistTls`, `SuspiciousTlsTraffic`, and
  other event types in the `src/graphql/event/` modules.
- Updated the GraphQL APIs related to account as the `customer_ids` field was
  added to the `Account` structure in the review-database.
- Added `confidence` field to `BlocklistTlsFields` event structure.
- Changed the behavior of the `EventListFilterInput::sensors` in event related
  GraphQL APIs.
  - If the `sensors` field is provided, only events collected from the sensors
    are returned.
  - If the `sensors` field is not provided, the software filters events from
    sensors owned by the customers the user belongs to.
- Replaced `Vec<u32>` with `Vec<ID>` for `customer_ids` and `tag_ids`. The
  affected GraphQL APIs are as follows:
  - Parameter type changes: `insertAccount`, `updateAccount`, `insertNetwork`,
    `updateNetwork`, `insertTriageResponse`, `updateTriageResponse`.
  - Return type changes: `account`, `accountList`, `triageResponse`,
    `triageResponseList`.
- Updated `removeTrustedDomain` GraphQL API to `removeTrustedDomains` to support
  multiple removals.
- Updated review-database to 0.37.0, which fixes event filtering by multiple IP
  addresses for `ExternalDdos`, `MultiHostPortScan`, and `RdpBruteForce`.
- Renamed `BlockList` to `Blocklist` and `block_list` to `blocklist` in line
  with the Rust API Guidelines for acronyms/compound words. This affects GraphQL
  APIs such as `eventList` and `eventStream` and may cause breaking changes for
  clients relying on the old field name.
- Changed behavior of blocklist, allowlist and trusted user agents updates to
  automatically broadcast without manual apply.
  - As a result of this change, the following GraphQL APIs used for manual apply
    have been removed: `applyBlockNetworks`, `applyAllowNetworks`, `applyTrustedUserAgent`
  - The following GraphQL APIs have been updated to immediately broadcast
    changes, without requiring a separate apply step: `insertAllowNetwork`,
    `removeAllowNetworks`, `updateAllowNetwork`, `insertBlockNetwork`,
    `removeBlockNetworks`, `updateBlockNetwork`, `insertTrustedUserAgents`,
    `removeTrustedUserAgents`, `updateTrustedUserAgent`
- Renamed `host_names` field to `hostnames` in GraphQL types: `FilterInput`,
  `EventListFilterInput`, and `Filter`. This affects GraphQL APIs such as
  `insertFilter`, `replaceFilter`, `filter`, and `filterList`.
- Enhanced password security by preventing password reuse in `updateAccount` and
  `resetAdminPassword` GraphQL APIs.
  - The `updateAccount` API now requires password changes to provide both old
    and new password values using the format `{ old: "...", new: "..." }`
    instead of just the new password.
  - Both APIs now validate that the new password is different from the current
    password and reject changes that attempt to reuse the current password.
- Modified code related to the packet attribute triage. The scoring
  functionality for packet attribute triage was previously not implemented, but
  is now correctly supported on the review-database side. To reflect this,
  the related code has been updated accordingly.
  - A new field `raw_event_kind` of type `RawEventKind` has been added to `PacketAttrInput`.
  - The same field has also been added as a return field to `PacketAttr`, which
    is one of the types used in triage-related GraphQL API queries.
  - Introduced new enum variants (`UInteger`, `Vector`, `IpAddr`, `Bool`) to the
    `ValueKind` enum for strict type matching of packet attributes.
  - This changes affects GraphQL APIs such as `insertTriagePolicy`,
    `updateTriagePolicy` , `triagePolicyList`, and `triagePolicy`. They may
    introduce breaking changes for clients relying on the previous GraphQL schema.
- Modified code related to node management. The review-database has introduced
  the concept of "external service" to clearly distinguish applications that
  provide an API for interaction and operate outside the REview agent ecosystem,
  from directly connected agents over QUIC. To reflect this concept, the
  node-related code has been updated accordingly.
  - Added new structs `ExternalService` and `ExternalServiceSnapshot`, along
    with enums `ExternalServiceStatus` and `ExternalServiceKind`, to represent
    configuration for external services. The previously used `Giganto` struct,
    which was responsible for storing configuration for the DataStore, has been
    removed and replaced by `ExternalService`.
  - Replaced the `giganto` field of type `Option<GigantoInput>` in both
    `NodeInput` and `NodeDraftInput` with an `external_services` field of type
    `Vec<ExternalServiceInput>`. The `GigantoInput` struct, which was limited to
    handling input for the DataStore only, has been removed. Configuration input
    for all external services—including DataStore—is now provided through `ExternalServiceInput`.
  - Breaking changes have been introduced in the GraphQL APIs (`nodeStatusList`,
    `nodeList`, `node`, `insertNode`, `updateNodeDraft`, `applyNode`). So
    clients that use the affected APIs may need to update their code to maintain
    compatibility.
- Modified `ThreatCategory` to include all MITRE categories.
  `Collection`, `DefenseEvasion`, `Persistence`, `PrivilegeEscalation`,
  `ResourceDevelopment` are added.

### Fixed

- Fixed a security issue where the `language`, `updateLanguage`, `theme`, and
  `updateTheme` APIs allowed changing another user's settings by providing a
  different `username` parameter.
  - The `username` parameter has been removed, and the APIs now extract the
    username from the JWT for authorization.
- Fixed a bug in the `updateNodeDraft` GraphQL API where adding a new agent to
  an already configured node could fail.
- Fixed an issue where GraphQL APIs using `EventListFilterInput` failed to
  filter events by `kinds`.
- Corrected instances of `referrer` to `referer` for the HTTP header field name
  to align with the official HTTP standard's spelling.

### Removed

- `graphql::get_trusted_user_agent_list` has been removed as it is no longer
  used.
- The `theme` and `language` GraphQL APIs are removed. Use the `myAccount`
  GraphQL API instead to retrieve equivalent information.
- The deprecated member `HttpThreat` of `ThreatCategory` is removed.

## [0.25.0] - 2025-01-27

### Added

- Added the `updateTrustedDomain` GraphQL API, allowing users to modify a
  trusted domain.
- Added `IpAddress` GraphQL custom scalar for IP addresses.
  - Applied it to the GraphQL APIs `ipLocation`, `ipLocationList`,
    `insertAccount`, `updateAccount`, `insertSamplingPolicy`, and
    `updateSamplingPolicy`.
  - The API returns the following error message when a value cannot be parsed as
    an `IpAddr` (e.g., when "abc" is given):

    ```text
    Failed to parse "IpAddress": Invalid IP address: abc (occurred while
    parsing "[IpAddress!]")
    ```

- Added the `theme` field to the `Account` struct to store the user's selected
  screen color mode. Accordingly, the functions for inserting and updating
  accounts have been modified, and new APIs have been added to retrieve and
  update the user's selected screen color mode.

### Changed

- The paginated GraphQL queries use different representations for cursors. The
  cursor values obtained from earlier versions of the API are not compatible
  with the new cursor values.
- Replaced the term source with sensor, where it refers to a device or software
  that captures or detects raw events. This update broadly affects GraphQL APIs
  that previously used source field as a parameter, and GraphQL APIs that return
  event, outlier, or triage related structs.
- Updated review-database to 0.34.0.
- The `ip2location::DB` argument for `serve` no longer needs to be wrapped in
  `Arc` and `Mutex`. This change simplifies the code and improves performance by
  removing unnecessary locking.
- Modified the type of `cluster_id` field of the detection event structures from
  `usize` to `Option<usize>`: `HttpThreat`, `ExtraThreat`, `NetworkThreat`,
  `WindowsThreat`.
- The GraphQL API for `WindowsThreat` event structure is changed to return `ID`
  type instead of `usize` type value for the `cluster_id` field.
- Updated `insertNode` GraphQL API to no longer require `config` for the
  `agents` parameter.
- Updated account-related GraphQL APIs to reflect the type change of
  `Account::max_parallel_sessions` from `Option<u32>` to `Option<u8>`.
  - The `account` and related queries such as `accountList` now return
    `maxParallelSessions` as an `Int` within the range of `u8`.
  - The `insertAccount` and `updateAccount` GraphQL APIs remain unchanged in
    their interfaces but now only accept parameters related to max parallel
    sessions within the range of `u8`.
- Changed `AgentManager::broadcast_trusted_user_agent_list` method signature
  from `&[u8]` to `&[String]`. Implementors of `AgentManager` will need to
  update their implementations. This change simplifies the API by removing
  serialization concerns from callers.
- Modified to broadcast the correct internal network list for each
  Semi-supervised Engine. The changes are as follows.
  - Renamed the `broadcast_internal_networks` method of to `AgentManager` trait
    to `send_agent_specific_internal_networks` as the functionality of
    `broadcast_internal_networks` changes from broadcast to fine-targeting nodes
    and agents using agent keys and hostnames to send.
  - Changed the argument type of the `send_agent_specific_internal_networks`
    method from `HostNetworkGroup` to `NetworksTargetAgentKeysPair` array. This
    change will allow the Central Management Server that implements
    `send_agent_specific_internal_networks` to provide the internal networks
    corresponding to the agent information of the Semi-supervised Engine.
  - Renamed `get_customer_id_of_node` to `agent_keys_by_customer_id` as the
    functionality of `get_customer_id_of_node` has changed. The function returns
    agent info list by all customer id.

### Removed

- Removed `graphql::account::reset_admin_password` function as it was obsoleted
  by the GraphQL API `resetAdminPassword`.

### Fixed

- Resolved an issue in the `applyNode` GraphQL API, where configuration values
  set to an empty string were not saved to the `config` in the database.
- Fixed an issue where configuration conversion failures were silently ignored,
  leading to incorrect None handling.

## [0.24.0] - 2024-11-19

### Added

- Added the `TimeSeriesGenerator` variant to the `AgentKind` enum.
- Added `signInWithNewPassword` GraphQL API for signing in with a new password.
  - The `signIn` GraphQL API now returns an error if the account was never
    signed in before. This change is part of enhancing account security by
    requiring all users to update their passwords upon their first signing in.

### Changed

- Modified `applyNode` GraphQL API logic to prevent notifying agents that are
  operating with local configuration.
- Updated `updateNodeDraft` GraphQL API to no longer require `config` in
  `NodeDraftInput::agents`.
- Updated review-database to 0.32.0.
- Renamed `AgentKind` enum variants to align with review-database.

### Fixed

- Added missing `node` field in `samplingPolicy` and `samplingPolicyList`
  GraphQL API responses in the `SamplingPolicy` object.

## [0.23.0] - 2024-10-23

### Changed

- Modified the `AgentManager` trait to accept `HostNetworkGroup` directly
  instead of its serialized form. This change decouples review-web from
  dictating the serialized form of `HostNetworkGroup`, which should be handled
  by the review-protocol crate.
- The `applyNode` GraphQL API now accepts a `NodeInput` argument, in order to
  validate that the provided node data matches the current state in the database
  before applying changes.
- The default connection size is no longer used. Instead, the maximum connection
  size is applied if users don't specify a size.
- Changed the distance search conditions for `rankedOutliers` GraphQL API.
  - start only: Search for outliers whose distance value is greater than or
    equal to the start value.

### Fixed

- Fixed `savedOutliers` and `rankedOutliers` to properly validate pagination
  parameters.
- Fixed to return results from the `rankedOutliers` GraphQL API in ascending
  order. This change ensures a consistent pattern for `rankedOutliers` cursors,
  helping users avoid confusion with various start and end cursor patterns when
  using query.
- Fixed the `rankedOutliers` GraphQL API
  - when `rankedOutliers` called with a cursor, the `RankedOutlier` value
    corresponding to that cursor is excluded from the returned results.
  - Removed the code associated with the `to` variable because `after` and
    `before` are not used together in the query.
  - Removed unnecessary `continue` that is performed after checking the number
    of outliers. This change will return results faster because not all outliers
    are checked.

## [0.22.0] - 2024-10-04

### Added

- Added the `ipLocationList` GraphQL API for multiple addresses.

### Changed

- Updated review-database to 0.31.0.
- Updated `nodeStatusList` GraphQL API response to include `nameDraft`,
  `profile`, `profileDraft`, and `gigantoDraft`, offering a more comprehensive
  view of the node's status.

### Fixed

- Fixed an issue in the `applyNode` GraphQL API where agents could not be
  properly identified.

### Removed

- The `AgentManager::get_config` method has been removed as part of the new
  configuration management approach. This aligns with the update to
  `review-protocol` version 0.7.0.

## [0.21.0] - 2024-09-05

### Added

- Added `Config` to the public API under the `backend` module to ensure all
  types used by the public traits `AgentManager` and `CertManager` are
  accessible.
- Added session limitation based on the `max_parallel_sessions` field of
  `Account` during sign-in.
- Added ip access control based on the `allow_access_from` field of `Account`
  during sign-in.
- Added `AgentManager::update_config` method to notify agents to update their
  configurations.
- Added new detected events:
  - `BlockListBootp`, `BlockListDhcp`, `SuspiciousTlsTraffic`
- Added the `language` GraphQL API to get the user's UI language selection, and
  the `updateLanguage` GraphQL API to modify it.

### Changed

- Changed to retrieve the admin account's name and password from the
  `REVIEW_ADMIN` environment variable, which is in `username:password` format,
  instead of using hardcoded credentials.
- Moved `AgentManager` and `CertManager` traits from the `graphql` module to a
  newly created `backend` module. This change better organizes the code
  structure by separating concerns, as these traits are not directly related to
  the GraphQL API but are instead utilized within it.
- Updated depedencies, including:
  - Updated review-database to 0.30.0. As part of this update, the fields of
    detected events, including `BlockListConn`, `HttpThreat`, `BlockListNtlm`,
    `BlockListSmtp`, `BlockListSsh`, and `BlockListTls`, and `TorConnection` to
    align with the updated version of review-database.
  - Updated review-protocol to 0.4.2.
  - Updated rustls to version 0.23 and reqwest to version 0.12. These updates
    were made together to ensure the rustls version used by the reqwest library
    matches the version directly depended on by this module.
  - Updated async-graphql to 7. As part of this update, the `Mutation` and
    `Query` structures were split into substructures to avoid the "Requirement
    evaluation overflow" error when implementing the `MergedObject` trait. This
    is a bug in async-graphql 7.0.2 and later, and these structures will be
    merged back into one structure when async-graphql is patched for that bug in
    the future.
- Modified the `Node` and `NodeProfile` fields, along with updating
  `Node`-related CRUD APIs to align with the updated schema. The changes reflect
  the introduction of the new `Agent` table, which stores configuration data in
  TOML format strings.
- Added `category` field to TI db and rules.
- Added `category` fields to all the the detected events.
- Changed GraphQL API `preserveOutliers` to use `PreserveOutliersOutput` in its
  response.
  - Instead of returning the count of successfully marked outliers, this
    endpoint now returns a list of outliers that were not marked as saved.
- Changed GraphQL APIs to return `StringNumber` or `ID` instead of integers
  beyond `i32` in all applicable APIs.
- Refactored `AgentManager::ping` to return `Duration` instead of `i64`. This
  refactor improves the flexibility and accuracy of the `ping` method, making it
  more robust and aligned with Rust's time handling conventions.
- In the GraphQL API, modified the `ping` field in `NodeStatus` to return a
  `Float` (seconds) instead of a `Int` (microseconds). This change improves
  precision when converting the internal representation of the `ping` field to a
  GraphQL-compatible type.
- Added a `language` field to the `Account`. Consequently, the `account` and
  `accountList` API responses now include this field. The `insertAccount` and
  `updateAccount` GraphQL API endpoints are also updated to support the field.
- Updated the `applyNode` GraphQL API to align with the new node and agent
  management approach.
  - The API updates the database with draft values, notifies agents to update
    their configurations, and logs the changes, as long as each step is needed.
  - The `successModules` field has been removed from the API response. Instead,
    the response now includes `gigantoDraft`, representing the draft
    configuration of the Giganto module. If `gigantoDraft` is `None`, it means
    either the node does not have the Giganto module or the draft for the
    Giganto is unavailable. In the latter case, this indicates that the Giganto
    should be disabled, resulting in the node no longer having the Giganto
    module.
- Updated the `nodeStatusList` GraphQL API to align with the new node and agent
  management approach. Key changes include:
  - For nodes with the Manager module, the `ping` field now consistently returns
    0.0 instead of `None`. This change reflects the negligible round-trip time
    when the node has the Manager module, clarifying that the node is reachable
    and avoiding the potential misinterpretation that `None` might suggest the
    node is unreachable.
  - The API response now includes an `agents` field that provides detailed
    information about the agents on the node. This field is in `AgentSnapshot`,
    which contains `kind`, `storedStatus`, `config`, and `draft` attributes for
    each agent.
    - The `storedStatus` field now replaces the previous `piglet`, `reconverge`,
      and `learner` fields. `storedStatus` represents the agent's status as
      stored in the database. With the removal of agent-specific status fields,
      GraphQL clients now need to use the `kind` field to identify the agent
      type.
    - The `config` and `draft` fields replace the old `pigletConfig` and
      `hogConfig` fields. Providing both `config` and `draft` allows GraphQL
      clients to clearly differentiate between an agent's active configuration
      and its draft configuration, offering the flexibility to utilize both sets
      of information as needed.

### Removed

- Removed `get_node_settings` function as it is no longer used.
- The `AgentManager::set_config` method has been removed, due to the new
  configuration management approach. The central management server no longer
  sends updates directly to agents. Instead, it notifies them through the
  `update_config` method, prompting agents to request the updated configuration
  from the management server.

### Fixed

- Corrected the release date of `0.20.0` to `2024-04-25`.

## [0.20.0] - 2024-04-25

### Added

- `AgentManager::halt` method to shut down a host.
- Add unit test for `nodeStatusList` to check ordering of nodes and edges.
- Add `validate_and_process_pagination_params` to check input valid combinations
  of first, last, before, and after and apply it to GraphQL queries with
  pagination.
- Added `LockyRansomware` detection event.
- Added GraphQL query `resetAdminPassword` to allow resetting the password for
  an existing user categorized as `SystemAdministrator` for administrators
  utilizing the local network. This feature enhances the security and
  accessibility of user accounts, providing administrators with a streamlined
  method for password management.

### Changed

- GraphQL queries `accountList`, `allowNetworkList`, `blockNetworkList`,
  `categories`, `networkList`, `qualifiers`, `samplingPolicyList`,
  `loadRoundsByModel`, `statuses`, `templateList`, `torExitNodeList`,
  `triageResponseList`, `nodeStatusList`, `clusters`, `customerList`,
  `dataSourceList`, `eventList`, `roundsByCluster`, `trustedUserAgentList`,
  `trustedDomainList`, `rankedOutliers`, `savedOutliers`, `outliers`, `models`,
  `triagePolicyList`, `nodeList` now explicitly reject user input with
  combinations of (before, after), (first, before), and (last, after)
  parameters, following the GraphQL pagination documentation guidelines. This
  enhancement ensures better consistency and adherence to best practices in
  handling pagination requests.
- GraphQL queries `insertTidb` requires `dbfile` to be encoded string of `Tidb`
  instance that is serialized with `bincode::DefaultOptions::new().serialize`
  instead of `bincode::serialize`.
- GraphQL queries `updateTidb` requires `new` to be encoded string of `Tidb`
  instance that is serialized with `bincode::DefaultOptions::new().serialize`
  instead of `bincode::serialize`.
- Add the result of `get_config` of each module to `nodeStatusList` GraphQL API.
- Use `set_config` of `AgentManager`, instead of `send_and_recv` in `applyNode`
  GraphQL API.
- Use `halt` of `AgentManager`, instead of `send_and_recv` in `nodeShutdown`
  GraphQL API.
- Updated review-database to 0.27.0.
- Fix the `nodeStatusList` GraphQL API to return appropriate results for each
  field.
- Remove `giganto` from `NodeStatus` struct and `nodeStatusList`.
- Converted fields in the `nodeStatusList` GraphQL API response from returning
  `Option<i64>` and `Option<u64>` to using `StringNumber`, like
  `Option<StringNumber<i64>>` and `Option<StringNumber<u64>>`. This adjustment
  safeguards against potential data loss resulting from GraphQL's handling of
  `Int` types. Affected fields are `total_memory`, `used_memory`,
  `total_disk_space`, `used_disk_space`, and `ping`.

### Removed

- The implementor of `AgentManager` is now responsible for providing the
  appropriate behavior, because `AgentManager` no longer provides shared
  behavior for the following methods:
  - `broadcast_crusher_sampling_policy`
  - `get_process_list`
  - `get_resource_usage`
  - `ping`
  - `reboot`
- `AgentManager::send_and_recv` and `broadcast_to_crusher` has been removed
  because they exposed the underlying communication mechanism to the caller. The
  caller should now use the specific methods provided by `AgentManager` to
  interact with the agent.
- `AgentManager::default` has been removed that returns error.

### Fixed

- Corrected documentation for `NodeStatus::{total_memory, used_memory}` to
  specify that the numbers are in bytes, not in KB.

## [0.19.0] - 2024-03-18

### Changed

- Updated the `ModelIndicator` GraphQL type. Added `name` field as the name of
  the model indicator.
- Changed the return type of `indicatorList` GraphQL query to
  `[ModelIndicator!]!`.
- GraphQL query `updateExpirationTime` returns an error if the expiration time
  is less than one second.
- `init_expiration_time` and `update_jwt_expires_in` take `u32` instead of `i64`
  for the expiration time argument.
- `Node` struct now has `settings` and `settings_draft` of type `NodeSettings`,
  and `name` and `name_draft`. Upon initial insertion of `Node`, `name` must be
  provided, as it is used as the key of `Node` in the database. `name_draft` and
  `settings_draft` are introduced to support 2-step node-setting process, which
  is save & apply. `name_draft` and `settings_draft` fields mean that the data
  are only saved to the database. Once those are applied, the draft values are
  moved to `name`, and `settings`.
  - Renamed `updateNode` GraphQL API to `updateNodeDraft`, and modified
    parameter types. `old` to `NodeInput`, and `new` to `NodeDraftInput`.
  - `graphql::event::convert_sensors` uses `Node`'s `settings` value, to
    retrieve the hostnames of the sensors. This function is called by GraphQL
    APIs of `EventQuery` and `EventGroupQuery`.
  - `nodeStatusList` GraphQL API uses `hostname` from `Node`'s `settings` field.
  - `graphql::node::crud::get_node_settings` uses `Node`'s `settings` value.

### Removed

- Removed the obsoleted `ModelIndicatorOutput` GraphQL type. This type was
  previously used as return type of `indicatorList` GraphQL query. With
  advancements and improvements in our system, this type is no longer necessary
  and has been removed to streamline the codebase and enhance overall
  maintainability.

### Added

- Add unit tests to `customer_list` to check ordering of nodes and edges.
- `AgentManager::broadcast_crusher_sampling_policy` method to broadcast the
  sampling policy to the Crusher agents.
- `AgentManager::get_process_list` method to retrieve the list of processes
  usage running on host. It returns a `Vec` of `graphql::Process`.
- `AgentManager::get_resource_usage` method to retrieve the resource usage of a
  host. It returns `graphql::ResourceUsage`.
- `AgentManager::ping` method to measure the latency between the agent manager
  and a host.
- `AgentManager::reboot` method to reboot a host.
- `AgentManager::get_config` and `AgentManager::set_config` methods to get and
  set the configuration of an agent.
- Add `nodeShutdown` GraphQL API.
- Introduced `applyNode` GraphQL API, that applies draft values to modules and
  updates values in database. This API handles partial success of setting
  application settings, which may happen when a node carries multiple modules.
  The API returns the list of succeeded modules' names in
  `ApplyResult::success_modules`.

### Fixed

- Resolved an issue in the `processList` query function where applications were
  incorrectly identified by their agent ID instead of their application name.
  Previously, the function assumed the agent ID in the format
  "agent_id@hostname" directly corresponded to the application name, which was
  not always the case. This assumption did not support scenarios where multiple
  instances of the same application ran on the same host with unique agent IDs.
  The updated implementation now correctly identifies applications by their
  name, ensuring accurate application prioritization.

## [0.18.0] - 2024-02-26

### Added

- Add `apply_target_id` field to `Node` struct for reverting node status.
- Add `apply_in_progress` field to `Node` struct for reverting node status.
- Added the following GraphQL API to access workflow tags:
  - 'workflowTagList'
  - 'insertWorkflowTag'
  - 'removeWorkflowTag'
  - 'updateWorkflowTag'

### Fixed

- We've resolved an issue in the GraphQL API where the ordering of edges was
  inconsistent when using `last`/`before` pagination arguments. According to the
  GraphQL Cursor Connections Specification, the order of edges should remain the
  same whether using `first`/`after` or `last`/`before`, provided all other
  arguments are equal. Previously, our API returned edges in reverse order when
  `last`/`before` was used, which was contrary to the specification.
- Resolved a critical bug in the GraphQL API endpoint `updateCluster` where the
  user-specified `status_id` was being overwritten when `qualifier_id` change is
  requested at the same time.
  - The issue has been addressed to ensure that the user-provided `status_id` is
    now properly respected and retained.
  - User expecting `status_id` change when `qualifier_id` is changed will need
    to specify desired `qualifier_id` while updating cluster.
- When inserting a new filter using `filters.insert(new.name.clone(), new)`, the
  function now checks for conflicts in the filter collection.
  - If the `new.name` already exists, the function returns an error, preventing
    unintentional or malicious deletion of any filter.
  - This fix adds an extra layer of security, ensuring the integrity of the
    filter collection.

## [0.17.0] - 2024-01-19

### Added

- Add new `WindowsThreat` event message for Windows sysmon events.
- Add new `NetworkThreat` event message for network events.
- Add new `ExtraThreat` event message for misc log events.

### Changed

- Updated review-database to 0.23.0.

## [0.16.0] - 2024-01-15

### Added

- Added `ranked_outlier_stream` Graphql API to fetch `RankedOutlier`
  periodically.
  - Gets the id of the currently stored `Model`.
  - Generate a `RankedOutlier` iterator corresponding to the prefix of the
    `Model`'s id. If not first fetch, generate iterator since the last fetched
    key.
  - Stream through the `RankedOutlier` iterator, and repeat the behavior after a
    period of time.

### Changed

- Changed `Node` fields.
- Updated review-database to 0.22.1.
- Updated `column_statistics` according to review-database 0.21.0
  - Removed `event_range` argument.
  - Changed the `time` argument to `Vec<NaiveDateTime>`.
  - After adjustment, `column_statistics` now returns all column statistics of
    the specified `cluster` and created at the batch timestamp listed in the
    `time` argument.
  - The timestamp is now added to the return value field `batch_ts`,
    representing the batch timestamp for the specified `Statistics`.
  - The returned `Statistics` are now sorted according to `batch_ts` and
    `column_index`.

## [0.15.0] - 2023-11-15

### Changed

- Change the type of `id` in `ranked_outlier`/`saved_outlier` queries to
  `StringNumber`.
- Modified Ranked Outliers graphql query to take in a SearchFilter with `tag`
  and `remark`
- Change the distance search conditions for `ranked outliers`.
  - Start only: Search for outliers with the same distance value
  - Start/End: Search for outliers with distance values in the range.
- Change the data type of the `id` in the `RankedOutlier` structure from
  `StringNumber` to `ID`.
- Change the part about `RankedOutlierTotalCount` to count the total count
  differently depending on whether it is `saved_outliers` or `ranked_outliers`.

## [0.14.5] - 2023-11-02

### Changed

- Modified Ranked Outliers graphql query to take in a SearchFilter with distance
  range and time range

### Added

- Added new method for Ranked Outliers `load_ranked_outliers_with_filter`,
  `load_nodes_with_search_filter`, and `iter_through_search_filter_nodes` to
  load Ranked Outliers depending on new Search Filter.

## [0.14.4] - 2023-10-19

### Added

- Added `processList` graphql query to get the host's list of processes.
- Add block list event.
  - DceRpc: `BlockListDceRpc`
  - Ftp: `BlockListFtp`
  - Http: `BlockListHttp`
  - Kerberos: `BlockListKerberos`
  - Ldap: `BlockListLdap`
  - Mqtt: `BlockListMqtt`
  - Nfs: `BlockListNfs`
  - Ntlm: `BlockListNtlm`
  - Rdp: `BlockListRdp`
  - Smb: `BlockListSmb`
  - Smtp: `BlockListSmtp`
  - Ssh: `BlockListSsh`
  - tls: `BlockListTls`

### Changed

- Updated review-database to 0.20.0.

### Fix

- Fix to provide multiple `country codes`/`Customers` for events with multiple
  `addresses`. (`RdpBruteForce`, `MultiHostPortScan`, `ExternalDdos`)

## [0.14.3] - 2023-09-04

### Changed

- Refactor the event processing code by separating it into protocol files.
- Modify outlier query to read outlier events from Rocks db.

## [0.14.2] - 2023-08-22

### Added

- Add block list event.
  - Conn: `BlockListConn`
  - Dns: `BlockListDns`

### Changed

- Modified `FtpBruteForce`, `LdapBruteForce`, `RdpBruteForce` events to align
  with the event fields provided.
- Updated review-database to 0.17.1.

## [0.14.1] - 2023-07-06

### Added

- Supports more events.
  - Dns: `CryptocurrencyMiningPool`
  - Ftp: `FtpBruteForce`, `FtpPlainText`
  - Ldap: `LdapBruteForce`, `LdapPlainText`
  - Http: `NonBrowser`
  - Session: `PortScan`, `MultiHostPortScan`, `ExternalDdos`

### Changed

- Updated review-database to 0.15.2.

## [0.14.0] - 2023-06-20

### Added

- Added five new GraphQL API methods:
  - `trusted_user_agent_list`: This new method allows users to retrieve the
    trusted user agent list.
  - `insert_trusted_user_agents`: This new feature enables users to insert
    trusted user agents into the list.
  - `remove_trusted_user_agents`: Users can now delete trusted user agents from
    the list using this method.
  - `update_trusted_user_agent`: This feature has been added to enable users to
    update the details of a trusted user agent.
  - `apply_trusted_user_agent`: This new method allows a list of trusted user
    agents to be applied to all `hog` associated with `REview`.

### Changed

- The `srcPort` and `dstPort` types in both `TorConnection` and
  `RepeatedHttpSessions` have been changed. These types were previously
  `!String` but have now been changed to `!Int`. This change will enhance data
  consistency and reduce errors related to data type mismatches.

## [0.13.1] - 2023-06-16

### Fixed

- Reverted an accidantal change made to the serialization of allow/block
  networks in 0.13.0.

## [0.13.0] - 2023-06-15

### Changed

- Updated review-database to 0.15.0.

## [0.12.0] - 2023-06-10

### Changed

- Updated review-database to 0.14.1.

## [0.11.0] - 2023-06-08

### Added

- Added new fields to the `Event` enum internal struct provided via GraphQL for
  enhanced `detect event filtering`. This will allow more detailed filtering
  capabilities in the GraphQL API.
- Introduced a `ping` field to `NodeStatus` struct, accessible via the
  `NodeStatusList` query. As part of this change, we updated the `status::load`
  function to include the `ping` field in the response of the `NodeStatusList`
  query. This enhancement allows users to retrieve the `ping` status of nodes
  using the GraphQL API.
- Updated the `status::load` function to include the `ping` field in the
  response of the `NodeStatusList` query. This change enables users to retrieve
  the `ping` status of nodes via the GraphQL API.

### Changed

- Modified serialization method in broadcasting of internal networks, allowlist
  and blocklist. The new implementation now uses
  `bincode::DefaultOptions::new().serialize()` instead of
  `bincode::serialize()`. This change is aimed at maintaining consistency with
  other serialized data across our system.

## [0.10.0] - 2023-05-31

### Added

- To enhance security and traceability, we have implemented a new logging
  feature which now writes a log message during specific user authentication
  activities.
  - User Sign-in Logging: A log message will be automatically generated each
    time a user signs in successfully.
  - User Sign-out Logging: In addition to sign-ins, we now log user sign-out
    events.
  - Sign-in Failure Logging: In an effort to help detect and mitigate potential
    security issues, we are now logging failed sign-in attempts. This includes
    the user identification (if applicable) and the reason for failure (e.g.,
    incorrect password, non-existent user ID, etc.).
- Added `eventstream` Graphql API to fetch events periodically.
  - Based on the `start` time, look for events in `EventDb` that meet the
    criteria and stream them.
  - After a period of time, look up the `EventDb` again, find the newly added
    events, stream them, and keep repeating.

### Changed

- Updated review-database to 0.13.2.

## [0.9.1] - 2023-05-25

### Added

- The `DomainGenerationAlgorithm` event in our `GraphQL` API query now includes
  a confidence field. This field will allow users to access and gauge the
  predictive certainty of the output.
- `AgentManager` trait has been extended with three new methods.
  - `broadcast_internal_networks`: This method is responsible for broadcasting
    the customer's network details, including intranet, extranet, and gateway IP
    addresses to clients.
  - `broadcast_allow_networks`: This method sends the IP addresses that are
    always accepted as benign to the clients.
  - `broadcast_block_networks`: This method broadcasts the IP addresses that are
    always considered suspicious.
- Four new functions have been added to the `graphql` module to assist with the
  implementation of the `AgentManager` trait:
  - `graphql::get_allow_networks`: Fetches the list of IP addresses that are
    always accepted as benign.
  - `graphql::get_block_networks`: Fetches the list of IP addresses that are
    always considered suspicious.
  - `graphql::get_customer_networks`: Gets the customer's network details,
    including intranet, extranet, and gateway IP addresses.
  - `get_customer_id_of_review_host`: Returns the customer ID associated with
    the review host.
- Two new GraphQL API methods have been added:
  - `applyAllowNetworks`: Applies the list of IP addresses that are always
    accepted as benign.
  - `applyBlockNetworks`: Applies the list of IP addresses that are always
    considered suspicious.

### Changed

- The behavior when a new node is added or the customer of a node is changed,
  has been updated to broadcast the customer networks of the node.
- If the customer networks of a node are updated, the changes are now broadcast.
  This provides an additional layer of communication to keep the system
  up-to-date with changes.

## [0.9.0] - 2023-05-22

### Changed

- Updated review-database to 0.12.0.
- Starting from this version, the policy field for TimeSeries data will be set
  to the same value as the source field. For other data types, the policy field
  will be set to null.

## [0.8.1] - 2023-05-18

### Changed

- The `update_traffic_filter_rules` function has been updated to explicitly take
  a `host_id` as an argument, replacing the previous `agent_id@host_id` argument
  format.
- Allows the clearing of filtering rules at an agent level by sending an empty
  rule set to the agent.

## [0.8.0] - 2023-05-18

### Added

- Extended `HttpThreat` object in the GraphQL API:
  - The `HttpThreat` object now exposes additional fields which encompass all
    the fields present in an HTTP request. Details of these additional fields
    can be found in the updated schema.
  - Introduced a new field, matched_to, within the `HttpThreat` object. This
    field presents all the patterns that correspond with the HTTP request.

### Changed

- Updated review-database to 0.11.0.

## [0.7.0] - 2023-05-16

### Changed

- Updated review-database to 0.10.1.

## [0.6.0] - 2023-05-15

### Added

- Added `kind` field to the return values of `dataSourceList` API.

### Changed

- From the GraphQL APIs `signIn` and `refreshToken`, the username field has been
  removed from the `AuthPayload` return object. This is due to redundancy as the
  caller of `signIn` or `refreshToken` already possesses knowledge of the
  username.
- Updated review-database to 0.9.0.

## [0.5.0] - 2023-05-08

### Changed

- Updated review-database to 0.8.0.

### Fixed

- Resolved an issue with the GraphQL query `clusters` that was introduced in
  version 0.4.0 due to a database schema change. The `clusters` query is now
  functional again, allowing users to retrieve cluster data as expected.

## [0.4.1] - 2023-05-05

### Added

- Added a GraphQL query, `rankedOutliers`, to retrieve outliers.

## [0.4.0] - 2023-05-04

### Changed

- Updated `review-database` to 0.7.1.

## [0.3.0] - 2023-05-02

### Changed

- Updated `ip2location` to 0.4.2.
- Updated `review-database` to 0.7.0.
- GraphQL API `columnStatistics`: This query's parameters have been modified to
  support event source.
  - Replaced separate firstEventId: Int and lastEventId: Int parameters with a
    single eventRange: EventRangeInput parameter.
  - EventRangeInput is a new input type that includes the following required
    fields:
    - firstEventId: !Int (equivalent to the previous firstEventId parameter).
    - lastEventId: !Int (equivalent to the previous lastEventId parameter).
    - eventSource: !String (a new required field indicating the source of the
      events).

## [0.2.0] - 2023-04-27

### Changed

- Added `port/procotol` to traffic filter rule to filter traffic in Piglet.

## [0.1.0] - 2023-04-24

### Added

- An initial version.

[0.59.0]: https://github.com/aicers/review-web/compare/0.58.0...0.59.0
[0.58.0]: https://github.com/aicers/review-web/compare/0.57.0...0.58.0
[0.57.0]: https://github.com/aicers/review-web/compare/0.56.0...0.57.0
[0.56.0]: https://github.com/aicers/review-web/compare/0.55.0...0.56.0
[0.55.0]: https://github.com/aicers/review-web/compare/0.54.0...0.55.0
[0.54.0]: https://github.com/aicers/review-web/compare/0.53.0...0.54.0
[0.53.0]: https://github.com/aicers/review-web/compare/0.52.1...0.53.0
[0.52.1]: https://github.com/aicers/review-web/compare/0.52.0...0.52.1
[0.52.0]: https://github.com/aicers/review-web/compare/0.51.1...0.52.0
[0.51.1]: https://github.com/aicers/review-web/compare/0.51.0...0.51.1
[0.51.0]: https://github.com/aicers/review-web/compare/0.50.0...0.51.0
[0.50.0]: https://github.com/aicers/review-web/compare/0.49.0...0.50.0
[0.49.0]: https://github.com/aicers/review-web/compare/0.48.1...0.49.0
[0.48.1]: https://github.com/aicers/review-web/compare/0.48.0...0.48.1
[0.48.0]: https://github.com/aicers/review-web/compare/0.47.0...0.48.0
[0.47.0]: https://github.com/aicers/review-web/compare/0.46.0...0.47.0
[0.46.0]: https://github.com/aicers/review-web/compare/0.45.0...0.46.0
[0.45.0]: https://github.com/aicers/review-web/compare/0.44.0...0.45.0
[0.44.0]: https://github.com/aicers/review-web/compare/0.43.0...0.44.0
[0.43.0]: https://github.com/aicers/review-web/compare/0.42.1...0.43.0
[0.42.1]: https://github.com/aicers/review-web/compare/0.42.0...0.42.1
[0.42.0]: https://github.com/aicers/review-web/compare/0.41.0...0.42.0
[0.41.0]: https://github.com/aicers/review-web/compare/0.40.0...0.41.0
[0.40.0]: https://github.com/aicers/review-web/compare/0.39.0...0.40.0
[0.39.0]: https://github.com/aicers/review-web/compare/0.38.0...0.39.0
[0.38.0]: https://github.com/aicers/review-web/compare/0.37.0...0.38.0
[0.37.0]: https://github.com/aicers/review-web/compare/0.36.0...0.37.0
[0.36.0]: https://github.com/aicers/review-web/compare/0.35.0...0.36.0
[0.35.0]: https://github.com/aicers/review-web/compare/0.34.0...0.35.0
[0.34.0]: https://github.com/aicers/review-web/compare/0.33.0...0.34.0
[0.33.0]: https://github.com/aicers/review-web/compare/0.32.0...0.33.0
[0.32.0]: https://github.com/aicers/review-web/compare/0.31.0...0.32.0
[0.31.0]: https://github.com/aicers/review-web/compare/0.30.1...0.31.0
[0.30.1]: https://github.com/aicers/review-web/compare/0.30.0...0.30.1
[0.30.0]: https://github.com/aicers/review-web/compare/0.29.4...0.30.0
[0.29.4]: https://github.com/aicers/review-web/compare/0.29.3...0.29.4
[0.29.3]: https://github.com/aicers/review-web/compare/0.29.2...0.29.3
[0.29.2]: https://github.com/aicers/review-web/compare/0.29.1...0.29.2
[0.29.1]: https://github.com/aicers/review-web/compare/0.29.0...0.29.1
[0.29.0]: https://github.com/aicers/review-web/compare/0.28.0...0.29.0
[0.28.0]: https://github.com/aicers/review-web/compare/0.27.0...0.28.0
[0.27.0]: https://github.com/aicers/review-web/compare/0.26.0...0.27.0
[0.26.0]: https://github.com/aicers/review-web/compare/0.25.0...0.26.0
[0.25.0]: https://github.com/aicers/review-web/compare/0.24.0...0.25.0
[0.24.0]: https://github.com/aicers/review-web/compare/0.23.0...0.24.0
[0.23.0]: https://github.com/aicers/review-web/compare/0.22.0...0.23.0
[0.22.0]: https://github.com/aicers/review-web/compare/0.21.0...0.22.0
[0.21.0]: https://github.com/aicers/review-web/compare/0.20.0...0.21.0
[0.20.0]: https://github.com/aicers/review-web/compare/0.19.0...0.20.0
[0.19.0]: https://github.com/aicers/review-web/compare/0.18.0...0.19.0
[0.18.0]: https://github.com/aicers/review-web/compare/0.17.0...0.18.0
[0.17.0]: https://github.com/aicers/review-web/compare/0.16.0...0.17.0
[0.16.0]: https://github.com/aicers/review-web/compare/0.15.0...0.16.0
[0.15.0]: https://github.com/aicers/review-web/compare/0.14.5...0.15.0
[0.14.5]: https://github.com/aicers/review-web/compare/0.14.4...0.14.5
[0.14.4]: https://github.com/aicers/review-web/compare/0.14.3...0.14.4
[0.14.3]: https://github.com/aicers/review-web/compare/0.14.2...0.14.3
[0.14.2]: https://github.com/aicers/review-web/compare/0.14.1...0.14.2
[0.14.1]: https://github.com/aicers/review-web/compare/0.14.0...0.14.1
[0.14.0]: https://github.com/aicers/review-web/compare/0.13.1...0.14.0
[0.13.1]: https://github.com/aicers/review-web/compare/0.12.0...0.13.1
[0.13.0]: https://github.com/aicers/review-web/compare/0.12.0...0.13.0
[0.12.0]: https://github.com/aicers/review-web/compare/0.11.0...0.12.0
[0.11.0]: https://github.com/aicers/review-web/compare/0.10.0...0.11.0
[0.10.0]: https://github.com/aicers/review-web/compare/0.9.1...0.10.0
[0.9.1]: https://github.com/aicers/review-web/compare/0.9.0...0.9.1
[0.9.0]: https://github.com/aicers/review-web/compare/0.8.1...0.9.0
[0.8.1]: https://github.com/aicers/review-web/compare/0.8.0...0.8.1
[0.8.0]: https://github.com/aicers/review-web/compare/0.7.0...0.8.0
[0.7.0]: https://github.com/aicers/review-web/compare/0.6.0...0.7.0
[0.6.0]: https://github.com/aicers/review-web/compare/0.5.0...0.6.0
[0.5.0]: https://github.com/aicers/review-web/compare/0.4.1...0.5.0
[0.4.1]: https://github.com/aicers/review-web/compare/0.4.0...0.4.1
[0.4.0]: https://github.com/aicers/review-web/compare/0.3.0...0.4.0
[0.3.0]: https://github.com/aicers/review-web/compare/0.2.0...0.3.0
[0.2.0]: https://github.com/aicers/review-web/compare/0.1.0...0.2.0
[0.1.0]: https://github.com/aicers/review-web/tree/0.1.0
