use review_database::{ChannelSegment, Node, NodeProfile};
use review_protocol::types::{
    ChannelMetrics, PacketChannel, PortMetrics, RecordMetrics, SensorMetrics, SensorRole,
};

use super::*;

const HOST: &str = "a.example.com";
const OTHER_HOST: &str = "b.example.com";
const PORT: &str = "0000:3b:00.0";
const SECOND: i64 = 1_000_000_000;
const HOUR: i64 = 60 * MINUTE;
const DAY: i64 = 24 * HOUR;
const CUSTOMER: u32 = 1;

struct Fixture {
    store: Store,
    now: i64,
    _dirs: [tempfile::TempDir; 2],
}

impl Fixture {
    /// Returns a store with a node of customer 1 with a sensor on each of the two
    /// hosts. Its now is hours after the nodes were registered.
    fn new() -> Self {
        let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        let store = Store::new(dirs[0].path(), dirs[1].path(), None).unwrap();
        for host in [HOST, OTHER_HOST] {
            store
                .node_map()
                .put(&node(host, CUSTOMER))
                .expect("a node can be stored");
        }
        let now = i64::try_from(jiff::Timestamp::now().as_nanosecond()).unwrap() + 2 * 60 * MINUTE;
        Self {
            store,
            now,
            _dirs: dirs,
        }
    }

    /// Stores a row of `sensor` on `host` that ended and arrived `ago` before
    /// now, changed by `edit`.
    fn row(&self, host: &str, sensor: &str, ago: i64, edit: impl FnOnce(&mut SensorMinute)) {
        self.row_ending(host, sensor, ago, self.now - ago, edit);
    }

    fn row_ending(
        &self,
        host: &str,
        sensor: &str,
        ago: i64,
        end: i64,
        edit: impl FnOnce(&mut SensorMinute),
    ) {
        let mut row = minute(self.now - ago);
        row.metrics.end = end;
        edit(&mut row);
        self.store
            .metrics_map()
            .store_sensor_minute(host, sensor, end, &row)
            .unwrap();
    }

    fn reasons(&self, members: Vec<ChannelMember>) -> Vec<ChannelObstacleReason> {
        self.reasons_for(CUSTOMER, members)
    }

    fn reasons_for(
        &self,
        customer_id: u32,
        members: Vec<ChannelMember>,
    ) -> Vec<ChannelObstacleReason> {
        let channel = channel(members);
        let all = channel_obstacles(
            &self.store,
            customer_id,
            std::slice::from_ref(&channel),
            self.now,
        )
        .unwrap();
        assert_eq!(all.len(), 1);
        all.into_iter()
            .flatten()
            .map(|obstacle| obstacle.reason)
            .collect()
    }
}

fn node(host: &str, customer_id: u32) -> Node {
    let sensor = review_database::Agent {
        node_id: u32::MAX,
        key: "sensor".to_string(),
        kind: AgentKind::Sensor,
        status: review_database::AgentStatus::Enabled,
        config: None,
        draft: None,
        installed_version: None,
        installed_commit: None,
        lifecycle: review_database::Lifecycle::NotInstalled,
        bound_addrs: vec![],
        instance: None,
        run_as_root: false,
        run_as_root_draft: None,
        privilege_profile: None,
    };
    Node {
        host_address: None,
        id: u32::MAX,
        name: host.to_string(),
        name_draft: None,
        profile: Some(NodeProfile {
            customer_id,
            description: String::new(),
            hostname: host.to_string(),
        }),
        profile_draft: None,
        agents: vec![sensor],
        external_services: vec![],
        creation_time: jiff::Timestamp::now(),
    }
}

fn channel(members: Vec<ChannelMember>) -> Channel {
    Channel {
        id: 1,
        name: "channel".to_string(),
        segment: ChannelSegment::Unspecified,
        members,
        store_all: None,
    }
}

fn member(host: &str, channel_vlan: Option<u16>) -> ChannelMember {
    ChannelMember {
        sensor: format!("piglet.{host}"),
        input_port: PORT.to_string(),
        channel_vlan,
    }
}

fn entry(channel_vlan: Option<u16>, rx_packets: u64) -> ChannelMetrics {
    ChannelMetrics {
        channel: PacketChannel {
            input_port: PORT.to_string(),
            channel_vlan,
        },
        rx_packets,
        rx_bytes: 0,
        ring_dropped: 0,
        stored_packets: 0,
        stored_bytes: 0,
        not_stored_packets: 0,
        storing: false,
    }
}

/// Returns a row that arrived at `received`, on time, with the port up and an
/// entry for VLAN 10.
fn minute(received: i64) -> SensorMinute {
    SensorMinute {
        received,
        metrics: SensorMetrics {
            process_start: 1,
            start: received - MINUTE,
            end: received,
            length: Duration::from_secs(60),
            age: Duration::from_secs(1),
            role: SensorRole::Integrated,
            ports: vec![PortMetrics {
                input_port: PORT.to_string(),
                link: LinkState::Up,
                link_down: Some(Duration::ZERO),
                link_changes: Some(0),
                rx_packets: Some(1),
                rx_bytes: Some(1),
                ierrors: None,
                imissed: None,
                rx_nombuf: None,
                ring_dropped: 0,
                duplicates: 0,
                excess_vlan_tags: 0,
                unparsed: 0,
                malformed: 0,
                files_not_stored: 0,
            }],
            channels: vec![entry(Some(10), 1), entry(Some(4095), 1)],
            records: RecordMetrics {
                created: 0,
                unsent: 0,
                not_created: 0,
                pending_memory_percent: None,
                giganto_name: None,
                disconnected: false,
            },
            storage: None,
        },
    }
}

#[test]
fn a_channel_without_members_cannot_be_judged() {
    let fixture = Fixture::new();
    let obstacles =
        channel_obstacles(&fixture.store, CUSTOMER, &[channel(vec![])], fixture.now).unwrap();
    assert_eq!(
        obstacles,
        [[ChannelObstacle {
            member: None,
            reason: ChannelObstacleReason::NoMembers
        }]]
    );
}

#[test]
fn every_member_needs_values_and_the_obstacle_names_the_one_without() {
    let fixture = Fixture::new();
    fixture.row(HOST, "sensor", SECOND, |_| {});
    let members = vec![member(HOST, Some(10)), member(OTHER_HOST, Some(10))];
    let all = channel_obstacles(
        &fixture.store,
        CUSTOMER,
        &[
            channel(members.clone()),
            channel(vec![member(HOST, Some(10))]),
        ],
        fixture.now,
    )
    .unwrap();
    assert_eq!(
        all,
        [
            vec![ChannelObstacle {
                member: members.last().cloned(),
                reason: ChannelObstacleReason::NoValues
            }],
            vec![]
        ]
    );
}

#[test]
fn a_row_counts_for_three_minutes_after_it_arrived() {
    for (ago, expected) in [
        (3 * MINUTE, vec![]),
        (3 * MINUTE + 1, vec![ChannelObstacleReason::NoValues]),
        (-1, vec![ChannelObstacleReason::NoValues]),
    ] {
        let fixture = Fixture::new();
        fixture.row(HOST, "sensor", ago, |_| {});
        assert_eq!(
            fixture.reasons(vec![member(HOST, Some(10))]),
            expected,
            "{ago}"
        );
    }
}

#[test]
fn a_late_row_does_not_count_even_if_it_arrived_last() {
    let fixture = Fixture::new();
    fixture.row(HOST, "sensor", SECOND, |row| {
        row.metrics.age = Duration::from_secs(120) + Duration::from_nanos(1);
    });
    assert_eq!(
        fixture.reasons(vec![member(HOST, Some(10))]),
        [ChannelObstacleReason::NoValues]
    );
    fixture.row(HOST, "sensor", MINUTE, |row| {
        row.metrics.age = Duration::from_secs(120);
    });
    assert_eq!(fixture.reasons(vec![member(HOST, Some(10))]), []);
}

#[test]
fn a_row_without_the_port_does_not_count() {
    let fixture = Fixture::new();
    fixture.row(HOST, "sensor", SECOND, |row| row.metrics.ports.clear());
    assert_eq!(
        fixture.reasons(vec![member(HOST, Some(10))]),
        [ChannelObstacleReason::NoValues]
    );
}

#[test]
fn values_of_the_host_itself_are_no_values_of_its_sensor() {
    let fixture = Fixture::new();
    let host_row = review_database::PolledMinute::Host {
        host: HOST.to_string(),
        end: fixture.now - SECOND,
        values: review_database::HostMinute::default(),
    };
    fixture
        .store
        .metrics_map()
        .store_polled_minutes(&[host_row])
        .unwrap();
    let members = || vec![member(HOST, Some(10))];
    assert_eq!(
        fixture.reasons(members()),
        [ChannelObstacleReason::NoValues]
    );
    fixture.row(HOST, "sensor", SECOND, |_| {});
    assert_eq!(fixture.reasons(members()), []);
}

#[test]
fn the_link_is_down_at_the_end_or_for_a_part_of_the_minute() {
    for (link, link_down, expected) in [
        (LinkState::Up, Some(Duration::ZERO), None),
        (LinkState::Down, Some(Duration::from_secs(60)), Some(())),
        (LinkState::Down, None, Some(())),
        (LinkState::Up, Some(Duration::from_nanos(1)), Some(())),
        (LinkState::Unknown, None, None),
        (LinkState::Unknown, Some(Duration::ZERO), None),
        (LinkState::Unknown, Some(Duration::from_secs(1)), Some(())),
    ] {
        let fixture = Fixture::new();
        fixture.row(HOST, "sensor", SECOND, |row| {
            let port = row.metrics.ports.first_mut().unwrap();
            port.link = link;
            port.link_down = link_down;
        });
        let expected: Vec<_> = expected
            .map(|()| ChannelObstacleReason::LinkDown)
            .into_iter()
            .collect();
        assert_eq!(
            fixture.reasons(vec![member(HOST, Some(10))]),
            expected,
            "{link:?} {link_down:?}"
        );
    }
}

#[test]
fn a_channel_needs_an_entry_of_its_own_which_can_be_zero() {
    let fixture = Fixture::new();
    fixture.row(HOST, "sensor", SECOND, |row| {
        row.metrics.channels = vec![entry(Some(4095), 9), entry(Some(20), 0)];
    });
    assert_eq!(fixture.reasons(vec![member(HOST, Some(20))]), []);
    for vlan in [Some(10), None] {
        assert_eq!(
            fixture.reasons(vec![member(HOST, vlan)]),
            [ChannelObstacleReason::NotCountedApart]
        );
    }
}

#[test]
fn of_two_sensors_on_a_host_the_row_that_arrived_last_decides() {
    let down = |row: &mut SensorMinute| {
        row.metrics.ports.first_mut().unwrap().link = LinkState::Down;
    };
    for (first, second) in [("one", "two"), ("two", "one")] {
        let fixture = Fixture::new();
        fixture.row(HOST, first, 2 * MINUTE, down);
        fixture.row(HOST, second, MINUTE, |_| {});
        assert_eq!(fixture.reasons(vec![member(HOST, Some(10))]), []);
        fixture.row(HOST, first, SECOND, down);
        assert_eq!(
            fixture.reasons(vec![member(HOST, Some(10))]),
            [ChannelObstacleReason::LinkDown]
        );
    }
}

#[test]
fn the_time_of_arrival_decides_and_not_the_end_of_the_row() {
    let fixture = Fixture::new();
    fixture.row_ending(HOST, "sensor", MINUTE, fixture.now + DAY, |row| {
        row.metrics.ports.first_mut().unwrap().link = LinkState::Down;
    });
    // The sensor's clock was set back by a day between the two rows.
    fixture.row(HOST, "sensor", SECOND, |_| {});
    assert_eq!(fixture.reasons(vec![member(HOST, Some(10))]), []);
}

#[test]
fn behind_a_late_row_a_clock_may_be_off_by_an_hour() {
    for (off, expected) in [
        (HOUR, vec![]),
        (-HOUR, vec![]),
        (HOUR + 1, vec![ChannelObstacleReason::NoValues]),
        (-HOUR - 1, vec![ChannelObstacleReason::NoValues]),
        (DAY, vec![ChannelObstacleReason::NoValues]),
    ] {
        let fixture = Fixture::new();
        fixture.row_ending(HOST, "sensor", MINUTE, fixture.now + off, |_| {});
        // The row stored last decides, wherever it ends.
        assert_eq!(fixture.reasons(vec![member(HOST, Some(10))]), [], "{off}");
        // A message of a while ago is sent again and stored last.
        late_row(&fixture, SECOND, fixture.now + off - 30 * MINUTE);
        assert_eq!(
            fixture.reasons(vec![member(HOST, Some(10))]),
            expected,
            "{off}"
        );
    }
}

/// Stores a late row of the sensor on `HOST` that arrived `ago` before now.
fn late_row(fixture: &Fixture, ago: i64, end: i64) {
    fixture.row_ending(HOST, "sensor", ago, end, |row| {
        row.metrics.age = Duration::from_mins(30);
    });
}

#[test]
fn a_row_is_found_after_a_clock_was_corrected_to_an_hour_off() {
    let fixture = Fixture::new();
    // The clock was 24 hours fast, and then one hour.
    for ago in [6, 5, 4] {
        let end = fixture.now + DAY - ago * MINUTE;
        fixture.row_ending(HOST, "sensor", ago * MINUTE, end, |_| {});
    }
    let end = fixture.now + HOUR - MINUTE;
    fixture.row_ending(HOST, "sensor", MINUTE, end, |_| {});
    // A message from before the correction arrives late.
    late_row(&fixture, SECOND, fixture.now + DAY - 30 * MINUTE);
    assert_eq!(fixture.reasons(vec![member(HOST, Some(10))]), []);
    let other = ChannelMember {
        input_port: "p9".to_string(),
        ..member(HOST, Some(10))
    };
    assert_eq!(
        fixture.reasons(vec![other]),
        [ChannelObstacleReason::NoValues]
    );
}

#[test]
fn a_port_that_the_row_stored_last_lacks_is_found_ten_minutes_back() {
    for (before, expected) in [
        (MINUTE, vec![]),
        (10 * MINUTE - 1, vec![]),
        (10 * MINUTE, vec![ChannelObstacleReason::NoValues]),
        // The clock was set back by a day between the two rows.
        (-DAY, vec![ChannelObstacleReason::NoValues]),
    ] {
        let fixture = Fixture::new();
        let last = fixture.now - SECOND;
        fixture.row_ending(HOST, "sensor", 2 * MINUTE, last - before, |_| {});
        fixture.row_ending(HOST, "sensor", SECOND, last, |row| {
            row.metrics.ports.clear();
        });
        assert_eq!(
            fixture.reasons(vec![member(HOST, Some(10))]),
            expected,
            "{before}"
        );
    }
}

/// How many minutes of rows [`history`] stores: two days.
const HISTORY: i64 = 2 * DAY / MINUTE;

/// Returns a store in which each of `sensors` on `HOST` has a row for every minute
/// of the last two days, all of them the customer's, with only the port given.
fn history(sensors: &[(&str, &str)]) -> Fixture {
    let mut fixture = Fixture::new();
    fixture.now += 2 * DAY;
    for (sensor, port) in sensors {
        for ago in (1..=HISTORY).rev() {
            fixture.row(HOST, sensor, ago * MINUTE, |row| {
                row.metrics.ports.first_mut().unwrap().input_port = (*port).to_string();
                for entry in &mut row.metrics.channels {
                    entry.channel.input_port = (*port).to_string();
                }
            });
        }
    }
    fixture
}

/// Returns the reasons for `members`, and how many rows were read besides those
/// stored last.
fn reasons_and_reads(
    fixture: &Fixture,
    members: Vec<ChannelMember>,
) -> (Vec<ChannelObstacleReason>, usize) {
    ROWS_READ.set(0);
    let reasons = fixture.reasons(members);
    (reasons, ROWS_READ.get())
}

fn member_of_port(port: &str) -> ChannelMember {
    ChannelMember {
        input_port: port.to_string(),
        ..member(HOST, Some(10))
    }
}

#[test]
fn of_a_long_history_only_ten_minutes_are_read_for_a_port_the_last_row_lacks() {
    let fixture = history(&[("one", "p1"), ("two", "p2")]);
    // Of each sensor whose last row lacks the port, ten rows are read, once.
    for (ports, expected) in [
        (vec!["p1"], (vec![], 10)),
        (vec!["p2"], (vec![], 10)),
        (vec!["p1", "p2", "p1"], (vec![], 20)),
        (vec!["p9"], (vec![ChannelObstacleReason::NoValues], 20)),
        (
            vec!["p9", "p1", "p8"],
            (vec![ChannelObstacleReason::NoValues; 2], 20),
        ),
    ] {
        let members = ports.iter().copied().map(member_of_port).collect();
        assert_eq!(reasons_and_reads(&fixture, members), expected, "{ports:?}");
    }
}

#[test]
fn of_a_long_history_only_an_hour_around_now_is_read_behind_a_late_backlog() {
    let fixture = history(&[("sensor", "p1")]);
    // Messages of a day ago arrive between the current ones.
    for behind in (1..=30).rev() {
        late_row(
            &fixture,
            behind * SECOND,
            fixture.now - DAY - behind * SECOND,
        );
    }
    // One row for each of the last 60 minutes.
    for (port, expected) in [
        ("p1", vec![]),
        ("p9", vec![ChannelObstacleReason::NoValues]),
    ] {
        assert_eq!(
            reasons_and_reads(&fixture, vec![member_of_port(port)]),
            (expected, 60),
            "{port}"
        );
    }
}

#[test]
fn a_row_is_found_also_if_the_one_stored_last_was_deleted() {
    let fixture = Fixture::new();
    fixture.row(HOST, "sensor", MINUTE, |_| {});
    late_row(&fixture, SECOND, fixture.now - DAY);
    let metrics = fixture.store.metrics_map();
    let mut retention = review_database::MetricRetentionRun::new(fixture.now - DAY / 2, 0);
    while !metrics.retention_step(&mut retention).unwrap() {}
    let source = MetricSource {
        host: HOST.to_string(),
        kind: MetricSourceKind::Sensor("sensor".to_string()),
    };
    assert_eq!(metrics.last_stored_minute(&source).unwrap(), None);
    assert_eq!(fixture.reasons(vec![member(HOST, Some(10))]), []);
}

#[test]
fn a_row_counts_for_the_customer_that_had_the_sensor_at_its_end() {
    let fixture = Fixture::new();
    let members = || vec![member(HOST, Some(10))];
    let end = i64::try_from(jiff::Timestamp::now().as_nanosecond()).unwrap();
    fixture.row_ending(HOST, "sensor", MINUTE, end, |_| {});
    for (customer_id, expected) in [
        (CUSTOMER, vec![]),
        (2, vec![ChannelObstacleReason::NoValues]),
    ] {
        assert_eq!(fixture.reasons_for(customer_id, members()), expected);
    }

    // The sensor moves to customer 2, which does not get the earlier row.
    let map = fixture.store.node_map();
    let stored = map
        .iter(Direction::Forward, None)
        .map(Result::unwrap)
        .find(|node| node.name == HOST)
        .unwrap();
    let mut moved = stored.clone();
    moved.profile.as_mut().unwrap().customer_id = 2;
    fixture
        .store
        .node_map()
        .update(stored.id, &stored.into(), &moved.into())
        .unwrap();
    assert_eq!(fixture.reasons_for(CUSTOMER, members()), []);
    assert_eq!(
        fixture.reasons_for(2, members()),
        [ChannelObstacleReason::NoValues]
    );
    fixture.row(HOST, "sensor", SECOND, |_| {});
    assert_eq!(fixture.reasons_for(2, members()), []);
}

#[test]
fn a_member_that_names_no_sensor_has_no_values() {
    let fixture = Fixture::new();
    fixture.row(HOST, "sensor", SECOND, |_| {});
    for sensor in [
        HOST.to_string(),
        format!("hog.{HOST}"),
        "piglet".to_string(),
    ] {
        let member = ChannelMember {
            sensor,
            ..member(HOST, Some(10))
        };
        assert_eq!(
            fixture.reasons(vec![member]),
            [ChannelObstacleReason::NoValues]
        );
    }
}
