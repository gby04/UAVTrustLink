/* SPDX-License-Identifier: Apache-2.0 */

#include "sm2_tinypki.h"
#include <openssl/evp.h>
#include <openssl/opensslv.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define APP_OK(label) printf("[OK] %s\n", label)
#define APP_CHECK(cond, label)                                                \
    do                                                                         \
    {                                                                          \
        if (!(cond))                                                           \
        {                                                                      \
            fprintf(stderr, "[FAIL] %s\n", label);                            \
            return 1;                                                          \
        }                                                                      \
        APP_OK(label);                                                         \
    } while (0)

static int openssl_cipher_available(const char *name)
{
#if OPENSSL_VERSION_MAJOR >= 3
    EVP_CIPHER *cipher = EVP_CIPHER_fetch(NULL, name, NULL);
    if (!cipher)
        return 0;
    EVP_CIPHER_free(cipher);
    return 1;
#else
    return EVP_get_cipherbyname(name) != NULL;
#endif
}

typedef struct
{
    sm2_private_key_t private_key;
    sm2_ec_point_t public_key;
    sm2_pki_transparency_witness_t meta;
} witness_slot_t;

static int init_witness(witness_slot_t *slot, const char *id)
{
    if (!slot || !id)
        return 0;
    memset(slot, 0, sizeof(*slot));
    if (sm2_pki_generate_ephemeral_keypair(&slot->private_key, &slot->public_key)
        != SM2_PKI_SUCCESS)
        return 0;
    size_t id_len = strlen(id);
    if (id_len > sizeof(slot->meta.witness_id))
        return 0;
    memcpy(slot->meta.witness_id, id, id_len);
    slot->meta.witness_id_len = id_len;
    slot->meta.key_version = SM2_PKI_WITNESS_KEY_DEFAULT_VERSION;
    slot->meta.valid_from = 0;
    slot->meta.valid_until = SM2_PKI_WITNESS_KEY_VALID_UNTIL_OPEN;
    slot->meta.public_key = slot->public_key;
    return 1;
}

static int issue_identity(sm2_pki_service_ctx_t *service, const char *identity,
    uint8_t usage, uint64_t now_ts, sm2_ic_cert_result_t *cert,
    sm2_private_key_t *temp_private_key)
{
    sm2_ic_cert_request_t request;
    memset(&request, 0, sizeof(request));
    if (sm2_pki_identity_register(
            service, (const uint8_t *)identity, strlen(identity), usage)
        != SM2_PKI_SUCCESS)
        return 0;
    if (sm2_ic_create_cert_request(&request, (const uint8_t *)identity,
            strlen(identity), usage, temp_private_key)
        != SM2_IC_SUCCESS)
        return 0;
    if (sm2_pki_cert_authorize_request(service, &request) != SM2_PKI_SUCCESS)
        return 0;
    return sm2_pki_cert_issue(service, &request, now_ts, cert)
        == SM2_PKI_SUCCESS;
}

static int bind_policy(sm2_pki_service_ctx_t *service,
    const sm2_pki_transparency_policy_t *policy, uint64_t now_ts)
{
    uint8_t witness_digest[SM2_PKI_POLICY_DIGEST_LEN];
    uint8_t sync_digest[SM2_PKI_POLICY_DIGEST_LEN];
    if (sm2_pki_transparency_policy_digest(policy, witness_digest)
            != SM2_IC_SUCCESS
        || sm2_pki_default_sync_policy_digest(sync_digest) != SM2_IC_SUCCESS)
        return 0;
    return sm2_pki_service_set_epoch_policy_binding(service,
               SM2_PKI_DEFAULT_WITNESS_POLICY_VERSION, witness_digest,
               SM2_PKI_DEFAULT_SYNC_POLICY_VERSION, sync_digest, now_ts)
        == SM2_PKI_SUCCESS;
}

static int build_checkpoint(sm2_pki_service_ctx_t *service,
    const sm2_ec_point_t *ca_public_key,
    const sm2_pki_transparency_policy_t *policy, witness_slot_t *witnesses,
    size_t witness_count, uint64_t now_ts,
    sm2_pki_epoch_checkpoint_t *checkpoint)
{
    if (!bind_policy(service, policy, now_ts))
        return 0;
    memset(checkpoint, 0, sizeof(*checkpoint));
    if (sm2_pki_service_get_epoch_root_record(
            service, &checkpoint->epoch_root_record)
        != SM2_PKI_SUCCESS)
        return 0;

    size_t commitment_count = 0;
    if (sm2_pki_service_get_issuance_commitment_count(
            service, &commitment_count)
        != SM2_PKI_SUCCESS
        || commitment_count > 16U)
        return 0;
    sm2_pki_issuance_commitment_t commitments[16];
    memset(commitments, 0, sizeof(commitments));
    size_t exported_count = 0;
    if (commitment_count > 0U
        && (sm2_pki_service_export_issuance_commitments(service, 0, commitments,
                commitment_count, &exported_count)
                != SM2_PKI_SUCCESS
            || exported_count != commitment_count))
        return 0;

    for (size_t i = 0; i < witness_count; i++)
    {
        sm2_pki_epoch_witness_state_t state;
        sm2_pki_epoch_witness_state_init(&state);
        sm2_pki_error_t ret = sm2_pki_epoch_witness_sign_append_only(&state,
            &checkpoint->epoch_root_record, ca_public_key, now_ts, commitments,
            commitment_count, witnesses[i].meta.witness_id,
            witnesses[i].meta.witness_id_len, &witnesses[i].private_key,
            &checkpoint->witness_signatures[i]);
        sm2_pki_epoch_witness_state_cleanup(&state);
        if (ret != SM2_PKI_SUCCESS)
            return 0;
    }
    checkpoint->witness_signature_count = witness_count;
    return 1;
}

static int build_request(sm2_pki_client_ctx_t *client, const uint8_t *message,
    size_t message_len, uint64_t now_ts, sm2_auth_signature_t *signature,
    sm2_pki_evidence_bundle_t *evidence, sm2_pki_verify_request_t *request)
{
    const sm2_implicit_cert_t *cert = NULL;
    const sm2_ec_point_t *public_key = NULL;
    memset(signature, 0, sizeof(*signature));
    memset(evidence, 0, sizeof(*evidence));
    memset(request, 0, sizeof(*request));
    if (sm2_pki_sign(client, message, message_len, signature)
            != SM2_PKI_SUCCESS
        || sm2_pki_client_export_epoch_evidence(client, now_ts, evidence)
            != SM2_PKI_SUCCESS
        || sm2_pki_client_get_cert(client, &cert) != SM2_PKI_SUCCESS
        || sm2_pki_client_get_public_key(client, &public_key)
            != SM2_PKI_SUCCESS)
        return 0;
    request->cert = cert;
    request->public_key = public_key;
    request->message = message;
    request->message_len = message_len;
    request->signature = signature;
    request->evidence_bundle = evidence;
    return 1;
}

int main(void)
{
    const uint64_t base_now = 1760000000ULL;
    const uint8_t issuer[] = "UAVTrustLink-CA";
    const uint8_t usage = SM2_KU_DIGITAL_SIGNATURE | SM2_KU_KEY_AGREEMENT;

    sm2_pki_service_ctx_t *service = NULL;
    APP_CHECK(sm2_pki_service_create(&service, issuer, sizeof(issuer) - 1, 32,
                  300, base_now)
            == SM2_PKI_SUCCESS,
        "create remote CA service");

    sm2_ic_cert_result_t cert_a;
    sm2_ic_cert_result_t cert_b;
    sm2_private_key_t temp_a;
    sm2_private_key_t temp_b;
    memset(&cert_a, 0, sizeof(cert_a));
    memset(&cert_b, 0, sizeof(cert_b));
    memset(&temp_a, 0, sizeof(temp_a));
    memset(&temp_b, 0, sizeof(temp_b));
    APP_CHECK(issue_identity(service, "DRONE-A", usage, base_now + 1U, &cert_a,
                  &temp_a),
        "issue Drone A certificate");
    APP_CHECK(issue_identity(service, "DRONE-B", usage, base_now + 2U, &cert_b,
                  &temp_b),
        "issue Drone B certificate");

    sm2_ec_point_t ca_public_key;
    APP_CHECK(sm2_pki_service_get_ca_public_key(service, &ca_public_key)
            == SM2_PKI_SUCCESS,
        "read CA public key");

    witness_slot_t witness;
    APP_CHECK(init_witness(&witness, "edge-witness-uav"), "prepare edge witness");
    sm2_pki_transparency_policy_t policy = { &witness.meta, 1U, 1U };

    sm2_pki_client_ctx_t *drone_a = NULL;
    sm2_pki_client_ctx_t *drone_b = NULL;
    APP_CHECK(sm2_pki_client_create(&drone_a, &ca_public_key, service)
            == SM2_PKI_SUCCESS,
        "create Drone A client");
    APP_CHECK(sm2_pki_client_create(&drone_b, &ca_public_key, service)
            == SM2_PKI_SUCCESS,
        "create Drone B client");
    APP_CHECK(sm2_pki_client_set_transparency_policy(drone_a, &policy)
            == SM2_PKI_SUCCESS,
        "configure Drone A witness policy");
    APP_CHECK(sm2_pki_client_set_transparency_policy(drone_b, &policy)
            == SM2_PKI_SUCCESS,
        "configure Drone B witness policy");
    APP_CHECK(sm2_pki_client_import_cert(
                  drone_a, &cert_a, &temp_a, &ca_public_key)
            == SM2_PKI_SUCCESS,
        "import Drone A identity");
    APP_CHECK(sm2_pki_client_import_cert(
                  drone_b, &cert_b, &temp_b, &ca_public_key)
            == SM2_PKI_SUCCESS,
        "import Drone B identity");

    sm2_pki_epoch_checkpoint_t checkpoint;
    APP_CHECK(build_checkpoint(service, &ca_public_key, &policy, &witness, 1U,
                  base_now + 10U, &checkpoint),
        "build edge-signed checkpoint");
    APP_CHECK(sm2_pki_client_import_epoch_checkpoint(
                  drone_a, &checkpoint, base_now + 10U)
            == SM2_PKI_SUCCESS,
        "Drone A imports signed checkpoint");
    APP_CHECK(sm2_pki_client_import_epoch_checkpoint(
                  drone_b, &checkpoint, base_now + 10U)
            == SM2_PKI_SUCCESS,
        "Drone B imports signed checkpoint");

    sm2_private_key_t eph_priv_a;
    sm2_private_key_t eph_priv_b;
    sm2_ec_point_t eph_pub_a;
    sm2_ec_point_t eph_pub_b;
    APP_CHECK(sm2_pki_generate_ephemeral_keypair(&eph_priv_a, &eph_pub_a)
            == SM2_PKI_SUCCESS,
        "generate Drone A ephemeral key");
    APP_CHECK(sm2_pki_generate_ephemeral_keypair(&eph_priv_b, &eph_pub_b)
            == SM2_PKI_SUCCESS,
        "generate Drone B ephemeral key");

    const uint8_t transcript[] = "uav field encounter flight corridor 7";
    uint8_t bind_a[256];
    uint8_t bind_b[256];
    size_t bind_a_len = sizeof(bind_a);
    size_t bind_b_len = sizeof(bind_b);
    APP_CHECK(sm2_pki_secure_session_build_binding(&eph_pub_a, &eph_pub_b,
                  transcript, sizeof(transcript) - 1U, bind_a, &bind_a_len)
            == SM2_PKI_SUCCESS,
        "build Drone A handshake binding");
    APP_CHECK(sm2_pki_secure_session_build_binding(&eph_pub_b, &eph_pub_a,
                  transcript, sizeof(transcript) - 1U, bind_b, &bind_b_len)
            == SM2_PKI_SUCCESS,
        "build Drone B handshake binding");

    sm2_auth_signature_t sig_a;
    sm2_auth_signature_t sig_b;
    sm2_pki_evidence_bundle_t evidence_a;
    sm2_pki_evidence_bundle_t evidence_b;
    sm2_pki_verify_request_t req_a_to_b;
    sm2_pki_verify_request_t req_b_to_a;
    APP_CHECK(build_request(drone_a, bind_a, bind_a_len, base_now + 10U, &sig_a,
                  &evidence_a, &req_a_to_b),
        "build Drone A evidence bundle");
    APP_CHECK(build_request(drone_b, bind_b, bind_b_len, base_now + 10U, &sig_b,
                  &evidence_b, &req_b_to_a),
        "build Drone B evidence bundle");

    size_t matched = 0;
    APP_CHECK(sm2_pki_verify(drone_a, &req_b_to_a, base_now + 10U, &matched)
            == SM2_PKI_SUCCESS,
        "verify Drone B evidence from Drone A");
    APP_CHECK(sm2_pki_verify(drone_b, &req_a_to_b, base_now + 10U, &matched)
            == SM2_PKI_SUCCESS,
        "verify Drone A evidence from Drone B");

    uint8_t key_a[16];
    uint8_t key_b[16];
    uint8_t context_a[SM2_PKI_SESSION_CONTEXT_LEN];
    uint8_t context_b[SM2_PKI_SESSION_CONTEXT_LEN];
    APP_CHECK(sm2_pki_secure_session_establish(drone_a, &eph_priv_a, &eph_pub_a,
                  &req_b_to_a, &eph_pub_b, transcript,
                  sizeof(transcript) - 1U, base_now + 10U, key_a,
                  sizeof(key_a), context_a, &matched)
            == SM2_PKI_SUCCESS,
        "establish Drone A secure session");
    APP_CHECK(sm2_pki_secure_session_establish(drone_b, &eph_priv_b, &eph_pub_b,
                  &req_a_to_b, &eph_pub_a, transcript,
                  sizeof(transcript) - 1U, base_now + 10U, key_b,
                  sizeof(key_b), context_b, &matched)
            == SM2_PKI_SUCCESS,
        "establish Drone B secure session");
    APP_CHECK(memcmp(key_a, key_b, sizeof(key_a)) == 0
            && memcmp(context_a, context_b, sizeof(context_a)) == 0,
        "establish matching secure session keys");

    sm2_pki_secure_session_t session_a;
    sm2_pki_secure_session_t session_b;
    memset(&session_a, 0, sizeof(session_a));
    memset(&session_b, 0, sizeof(session_b));
    sm2_pki_aead_mode_t session_mode = SM2_AUTH_AEAD_MODE_SM4_GCM;
    const char *session_mode_name = "SM4-GCM";
    int have_sm4_aead = 1;
    if (openssl_cipher_available("SM4-GCM"))
    {
        session_mode = SM2_AUTH_AEAD_MODE_SM4_GCM;
        session_mode_name = "SM4-GCM";
    }
    else if (openssl_cipher_available("SM4-CCM"))
    {
        session_mode = SM2_AUTH_AEAD_MODE_SM4_CCM;
        session_mode_name = "SM4-CCM";
    }
    else
    {
        have_sm4_aead = 0;
    }

    if (have_sm4_aead)
    {
        APP_CHECK(sm2_pki_secure_session_init(&session_a, session_mode, key_a,
                      sizeof(key_a), context_a, sizeof(context_a),
                      SM2_PKI_SESSION_ROLE_INITIATOR)
                == SM2_PKI_SUCCESS,
            "initialize Drone A secure channel");
        APP_CHECK(sm2_pki_secure_session_init(&session_b, session_mode, key_b,
                      sizeof(key_b), context_b, sizeof(context_b),
                      SM2_PKI_SESSION_ROLE_RESPONDER)
                == SM2_PKI_SUCCESS,
            "initialize Drone B secure channel");
        printf("[OK] selected %s secure channel\n", session_mode_name);

        const uint8_t aad[] = "UAVTrustLink telemetry";
        const uint8_t plain[] = "alt=120m;speed=17mps;status=clear";
        uint8_t cipher[128];
        uint8_t recovered[128];
        uint8_t tag[SM2_AUTH_AEAD_TAG_MAX_LEN];
        size_t cipher_len = sizeof(cipher);
        size_t recovered_len = sizeof(recovered);
        size_t tag_len = sizeof(tag);
        uint64_t sequence = UINT64_MAX;
        APP_CHECK(sm2_pki_secure_session_encrypt(&session_a, aad,
                      sizeof(aad) - 1U, plain, sizeof(plain) - 1U, &sequence,
                      cipher, &cipher_len, tag, &tag_len)
                == SM2_PKI_SUCCESS,
            "encrypt telemetry packet");
        APP_CHECK(sm2_pki_secure_session_decrypt(&session_b, sequence, aad,
                      sizeof(aad) - 1U, cipher, cipher_len, tag, tag_len,
                      recovered, &recovered_len)
                == SM2_PKI_SUCCESS,
            "decrypt telemetry packet");
        APP_CHECK(recovered_len == sizeof(plain) - 1U
                && memcmp(recovered, plain, recovered_len) == 0,
            "encrypted telemetry recovered by peer");
    }
    else
    {
        APP_OK("SM4 AEAD provider unavailable; session key agreement verified");
    }

    sm2_pki_evidence_bundle_t tampered_evidence = evidence_b;
    tampered_evidence.epoch_digest[0] ^= 0x01U;
    sm2_pki_verify_request_t tampered_request = req_b_to_a;
    tampered_request.evidence_bundle = &tampered_evidence;
    APP_CHECK(sm2_pki_verify(drone_a, &tampered_request, base_now + 10U,
                  &matched)
            == SM2_PKI_ERR_VERIFY,
        "tampered evidence rejected");

    sm2_pki_secure_session_cleanup(&session_b);
    sm2_pki_secure_session_cleanup(&session_a);
    sm2_pki_client_destroy(&drone_b);
    sm2_pki_client_destroy(&drone_a);
    sm2_pki_service_destroy(&service);
    return 0;
}
