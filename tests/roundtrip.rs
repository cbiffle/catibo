//! Builds files with `output::Builder` and reads them back with `input`.

use std::io::Cursor;

use catibo::output::{encode_rle7_slice, Builder, LayerParams};
use catibo::{input, Magic};

const RES: [u32; 2] = [64, 40];

fn slice(seed: u8) -> Vec<u8> {
    (0..RES[0] * RES[1])
        .map(|i| if (i / 7) % 3 == 0 { seed } else { 0 })
        .collect()
}

fn build(version: u32, key: u32) -> Vec<u8> {
    let mut b = Builder::for_revision(Magic::CTB, version);
    b.resolution(RES)
        .printer_out_mm([192.0, 120.0, 200.0])
        .machine_type(b"TEST".to_vec())
        .encryption_key(key)
        .lift_dist_mm(5.0)
        .lift_speed_mmpm(60.0)
        .retract_speed_mmpm(150.0)
        .pwm_level(255);
    for (i, seed) in [255u8, 128, 2].iter().enumerate() {
        let mut data = vec![];
        encode_rle7_slice(slice(*seed).into_iter().peekable(), key, i as u32, &mut data);
        let z = 0.05 * (i + 1) as f32;
        if i == 1 {
            b.layer_with_params(
                z,
                12.5,
                2.0,
                LayerParams {
                    lift_dist_mm: 1.0,
                    lift_speed_mmpm: 30.0,
                    retract_speed_mmpm: 40.0,
                    pwm_level: 128.0,
                },
                data,
            );
        } else {
            b.layer(z, 3.0 + i as f32, 1.0, data);
        }
    }
    let mut out = Cursor::new(vec![]);
    b.write(&mut out).unwrap();
    out.into_inner()
}

fn check(file: &[u8], version: u32, key: u32) {
    let parsed = input::parse_file(file).unwrap();
    assert_eq!(parsed.magic.version.get(), version);
    assert_eq!(parsed.header.encryption_key(), key);
    assert_eq!(parsed.layer_table.len(), 3);
    assert_eq!(parsed.layer_table[1].exposure_s.get(), 12.5);
    for (i, seed) in [255u8, 128, 2].iter().enumerate() {
        let mut pixels = vec![];
        input::decode_multilevel_slice(
            parsed.layer_data[i],
            RES,
            i as u32,
            key,
            |_, _, v| pixels.push(v),
        )
        .unwrap();
        let expected: Vec<u8> = slice(*seed)
            .iter()
            .map(|&p| (usize::from(p >> 1) * 255 / 0x7f) as u8)
            .collect();
        assert!(pixels == expected, "layer {} pixels differ", i);
    }
}

#[test]
fn ctb_v2_round_trip() {
    for key in [0, 0x1234_5678] {
        let file = build(2, key);
        check(&file, 2, key);
        let parsed = input::parse_file(&file).unwrap();
        assert!(parsed.layer_ex.is_empty());
        match parsed.header {
            input::Headers::Split { ext_config2, .. } => {
                assert_eq!(ext_config2.per_layer_settings, 0);
                assert_eq!(ext_config2.encryption_mode, 0xF);
            }
            _ => panic!("wrong header style"),
        }
    }
}

#[test]
fn ctb_v3_round_trip_with_layer_params() {
    for key in [0, 0x1234_5678] {
        let file = build(3, key);
        check(&file, 3, key);
        let parsed = input::parse_file(&file).unwrap();
        assert_eq!(parsed.layer_ex.len(), 3);
        match parsed.header {
            input::Headers::Split { ext_config2, .. } => {
                assert_eq!(ext_config2.per_layer_settings, 0x30);
            }
            _ => panic!("wrong header style"),
        }
        for (i, (hdr, ex)) in
            parsed.layer_table.iter().zip(&parsed.layer_ex).enumerate()
        {
            assert_eq!(hdr.table_size.get(), 84);
            // The extended record embeds an identical copy of the table entry.
            assert_eq!(
                zerocopy::IntoBytes::as_bytes(hdr),
                zerocopy::IntoBytes::as_bytes(&ex.header)
            );
            assert_eq!(ex.total_size.get(), 84 + hdr.data_len.get());
            let (lift, speed, retract, pwm) =
                if i == 1 { (1.0, 30.0, 40.0, 128.0) } else { (5.0, 60.0, 150.0, 255.0) };
            assert_eq!(ex.lift_dist_mm.get(), lift);
            assert_eq!(ex.lift_speed_mmpm.get(), speed);
            assert_eq!(ex.retract_speed_mmpm.get(), retract);
            assert_eq!(ex.pwm_level.get(), pwm);
        }
    }
}
