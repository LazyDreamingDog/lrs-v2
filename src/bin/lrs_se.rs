use ark_bn254::Bn254;
use ark_ec::pairing::Pairing;
use ark_serialize::CanonicalSerialize;
use ark_std::thread::sleep;
use lrs_v2::constants::*;
use lrs_v2::lrs::setup;
use lrs_v2::lrs::sign;
use lrs_v2::lrs::verify;
use lrs_v2::lrs::CircDescriptor;
use lrs_v2::lrs::SignTime;
use lrs_v2::lrs::VerifyTime;
use lrs_v2::sma::ring_gen;
use std::env::args;

fn lrs_signature(n_iters: usize, ring_sizes: &[usize]) {
    let security_par = "128".to_string();
    let msg = "test message";

    let circ_desc = CircDescriptor {
        num_pub_io: NUM_PUB_IO_LRS_SE,
        num_commit_witness: NUM_COMMIT_WITNESS_LRS_SE,
        ioputs_name: IOPUTS_NAME_LRS_SE.iter().map(|s| s.to_string()).collect(),
        path_prefix: PATH_PREFIX_LRS_SE.to_string(),
        circuit_name: CIRCUIT_NAME_LRS_SE.to_string(),
    };

    let signer_idx = 1usize;
    let rng = &mut ark_std::test_rng();

    println!("===========================================");
    println!("LRS Performance Benchmark");
    println!("===========================================");
    println!("Testing ring sizes: {:?}", ring_sizes);
    println!("Iterations per ring size: {}", n_iters);
    println!("===========================================\n");

    for &ring_size_max in ring_sizes {
        println!("===========================================");
        println!("Ring size N = {}", ring_size_max);
        println!("===========================================");
        
        let (lrs_pvkey, circuit) =
            setup::setup::<ark_bn254::Bn254>(security_par.clone(), ring_size_max, &circ_desc);

        let mut ring = ring_gen::<_, ark_bn254::Bn254>(ring_size_max, signer_idx, rng);
        ring[signer_idx] = circuit.commit_witness[0];

        // Average the time taken for n_iters iterations
        // for signature generation and verification
        let mut sign_times = Vec::new();
        let mut verify_times = Vec::new();
        let mut proof_sizes = Vec::new();
        
        for _iter in 0..n_iters {
            let mut sign_time = SignTime::new();
            let signature = sign::sign::<ark_bn254::Bn254>(&lrs_pvkey, &circuit, &ring, msg, &mut sign_time);

            // Calculate proof size by serializing the signature
            let mut proof_bytes = Vec::new();
            signature.sma_comm.c_g1.serialize_compressed(&mut proof_bytes).unwrap();
            signature.sma_comm.c_b_g2.serialize_compressed(&mut proof_bytes).unwrap();
            signature.sma_proof.c_s_g1.serialize_compressed(&mut proof_bytes).unwrap();
            signature.sma_proof.pi.serialize_compressed(&mut proof_bytes).unwrap();
            signature.sma_proof.c_h_g1.serialize_compressed(&mut proof_bytes).unwrap();
            signature.sma_proof.c_u_g2.serialize_compressed(&mut proof_bytes).unwrap();
            signature.sma_proof.c_t_g2.serialize_compressed(&mut proof_bytes).unwrap();
            signature.sma_proof.pi_kzg.serialize_compressed(&mut proof_bytes).unwrap();
            signature.cc_proof.a.serialize_compressed(&mut proof_bytes).unwrap();
            signature.cc_proof.b.serialize_compressed(&mut proof_bytes).unwrap();
            signature.cc_proof.c.serialize_compressed(&mut proof_bytes).unwrap();
            signature.cc_proof.d.serialize_compressed(&mut proof_bytes).unwrap();
            signature.cc_proof.delta_prime.serialize_compressed(&mut proof_bytes).unwrap();
            for link_elem in &signature.link_proof {
                link_elem.serialize_compressed(&mut proof_bytes).unwrap();
            }
            let proof_size = proof_bytes.len();
            proof_sizes.push(proof_size);

            let mut verify_time = VerifyTime::new();
            let result =
                verify::verify::<ark_bn254::Bn254>(&lrs_pvkey, &ring, msg, &signature, &mut verify_time);
            assert!(result, "Signature verification failed");

            sign_times.push(sign_time);
            verify_times.push(verify_time);

            sleep(std::time::Duration::from_millis(100));
        }

        let sign_time_avg = sign_times.iter().fold(SignTime::new(), |acc, x| {
            SignTime {
                cc: acc.cc + x.cc,
                sma: acc.sma + x.sma,
                link: acc.link + x.link,
                sign: acc.sign + x.sign,
            }
        }) / n_iters as u32;

        let verify_time_avg = verify_times.iter().fold(VerifyTime::new(), |acc, x| {
            VerifyTime {
                cc: acc.cc + x.cc,
                sma: acc.sma + x.sma,
                link: acc.link + x.link,
                verify: acc.verify + x.verify,
            }
        }) / n_iters as u32;

        let proof_size_avg = proof_sizes.iter().sum::<usize>() / n_iters;
        
        println!("Results for N = {}:", ring_size_max);
        println!("  Proof Time (Sign Time): {:?}", sign_time_avg.sign);
        println!("    - CC component: {:?}", sign_time_avg.cc);
        println!("    - SMA component: {:?}", sign_time_avg.sma);
        println!("    - Link component: {:?}", sign_time_avg.link);
        println!("  Proof Size: {} bytes ({} KB)", proof_size_avg, proof_size_avg as f64 / 1024.0);
        println!("  Verify Time: {:?}", verify_time_avg.verify);
        println!("    - CC component: {:?}", verify_time_avg.cc);
        println!("    - SMA component: {:?}", verify_time_avg.sma);
        println!("    - Link component: {:?}", verify_time_avg.link);
        println!();
    }
    
    println!("===========================================");
    println!("Benchmark Complete");
    println!("===========================================");
}

fn main() {
    let args: Vec<String> = args().collect();
    let n_iters: usize = if args.len() > 1 {
        args[1].parse().unwrap_or(10)
    } else {
        10
    };
    
    // Test specific ring sizes: 16, 32, 64, 128, 256, 512, 1024, 2048, 4096
    let ring_sizes = vec![16, 32, 64, 128, 256, 512, 1024, 2048, 4096];
    
    println!("n_iters: {}", n_iters);
    lrs_signature(n_iters, &ring_sizes);
}

#[test]
fn test_lrs_signature() {
    lrs_signature(1, &[16]);
}
