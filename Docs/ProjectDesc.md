# End-to-End Messaging Application

**Project Description**

*Secure messaging with certificate-based authentication using a simple PKI*

---

## Project Overview

This project aims to develop a simple end-to-end encrypted messaging application that enables two instances to securely communicate over HTTP. The application will use public-key cryptographic algorithms (RSA or Diffie-Hellman) to exchange encryption keys and symmetric encryption algorithms (AES or DES) to encrypt and decrypt messages. All cryptographic algorithms will be implemented from scratch without relying on external libraries for core encryption functionalities.

To establish trust between communicating instances, the application will incorporate a simple Public Key Infrastructure (PKI) with a trusted Certificate Authority (CA). Each instance will obtain a CA-signed digital certificate that associates its identity with its public key. Before initiating communication, an instance will retrieve the intended recipient's certificate from the CA, verify the certificate, and extract the recipient's public key. The application will then continue with the existing key-exchange and encrypted messaging process.

## Important Note

- Each member should either be fully aware of the whole project functions or implement a core functionality to be properly evaluated in the individual assessment.
- The CA acts as a trusted third party responsible for issuing and signing endpoint certificates. Endpoints generate and retain their own private keys; private keys must never be sent to the CA or to other instances.

## Key Features

- **Instance-to-Instance Messaging:** Two instances can exchange encrypted messages through HTTP requests.
- **Key Exchange:** Securely exchange encryption keys using one of the public-key cryptography algorithms (RSA or Diffie-Hellman).
- **Message Encryption:** Encrypt and decrypt messages using symmetric encryption (AES or DES).
- **Custom Cryptography Implementation:** Cryptographic algorithms are fully implemented in Python or C#, without external libraries for core encryption/decryption.
- **Security:** Protect data integrity and confidentiality during transmission, and authenticate the public keys used during key establishment through CA-signed certificates.
- **PKI-Based Certificate Management:** A separate CA issues, signs, renews, and provides digital certificates for participating instances. Each instance checks for a valid certificate during initialization and requests one if it does not have one or if its existing certificate has expired.
- **Certificate-Based Authentication:** Before communicating with another instance, the initiating endpoint retrieves the recipient's certificate from the CA, verifies the CA signature, validity period, and recipient identity, and extracts the certified public key.

## Functional Requirements

### 1. Instance Initialization and Certificate Enrollment

- Each instance generates its public-private key pair for the selected key exchange algorithm.
- Instances can communicate over a pre-configured HTTP endpoint.
- During initialization, each instance checks whether it already has a locally stored digital certificate and whether that certificate is currently valid.
- If an instance does not have a certificate, it generates a Certificate Signing Request (CSR) containing its identity and public key, then submits the CSR to the CA.
- If an existing certificate has expired, the instance submits a renewal request to the CA to obtain a renewed certificate.
- The CA validates the enrollment or renewal request and, if approved, signs and issues an X.509 certificate that binds the instance identity to its public key.
- Each instance securely stores its certificate and corresponding private key locally.

### 2. Key Exchange and Certificate Verification

- Before initiating communication, Instance A requests Instance B's digital certificate from the CA using B's registered identity.
- The CA returns the corresponding certificate to Instance A.
- Instance A verifies the certificate's digital signature using the trusted CA public key or root CA certificate configured on the instance.
- Instance A checks the certificate's validity period and confirms that the identity in the certificate matches the intended recipient.
- If certificate verification succeeds, Instance A extracts Instance B's public key from the certificate.
- The instances use the verified public-key information in the selected key-exchange mechanism (RSA or Diffie-Hellman).
- Both instances compute a shared secret or exchange a symmetric key.
- If certificate verification fails, the instance must reject the certificate and abort the key-exchange process.

### 3. Message Encryption and Transmission

- The sender encrypts the message using AES or DES with the exchanged symmetric key.
- The encrypted message is sent as an HTTP POST request to the receiver's endpoint.
- The receiver decrypts the message using the shared symmetric key.

### 4. Error Handling

- Handle malformed requests and key mismatches.
- Handle missing, expired, invalid, or untrusted certificates.
- Handle certificate retrieval failures and rejected enrollment or renewal requests.
- Return appropriate HTTP response codes for successful and unsuccessful operations.

## Non-Functional Requirements

- **Performance:** Ensure efficient encryption and decryption operations for small text messages, while keeping certificate retrieval and verification overhead reasonable.
- **Reliability:** Ensure successful delivery of messages with HTTP response codes. Handle CA unavailability and certificate-management failures appropriately.
- **Security:** Use strong encryption (e.g., 128-bit AES or 64-bit DES), as specified in the original project. Certificate validation must be completed before trusting a recipient's public key.

## Technical Requirements

| Area | Requirement |
|---|---|
| Programming Language | Python or C#. |
| Network Protocol | HTTP for communication between messaging instances and for the CA API. |
| Key Exchange | RSA or Diffie-Hellman (choose one). |
| Symmetric Encryption | AES or DES (choose one). |
| Certificate Format | X.509 digital certificates. |
| Certificate Request | Certificate Signing Request (CSR). |
| Certificate Authority | A separate CA component responsible for certificate signing, issuance, renewal, and retrieval. |
| Certificate Trust | The CA public key or root CA certificate must be provisioned to each endpoint through a trusted initial configuration. |

## Project Workflow

### 1. Instance Initialization and Certificate Enrollment

1. Initialize the CA and generate its public-private key pair.
2. Provision the CA public key or root CA certificate to all participating instances through a trusted initial configuration.
3. Each instance generates its own public-private key pair and checks whether it already possesses a valid certificate.
4. If no certificate exists, the instance creates a CSR containing its identity and public key and submits it to the CA. If its existing certificate has expired, it submits a renewal request.
5. The CA validates the request, signs and issues the certificate, and returns it to the instance.
6. The instance securely stores its certificate and corresponding private key locally.

### 2. Certificate Retrieval and Verification

1. Instance A wants to communicate with Instance B.
2. Instance A requests B's certificate from the CA.
3. The CA returns B's digital certificate.
4. Instance A verifies the certificate using the trusted CA public key, checks its validity period, and confirms that the certificate belongs to Instance B.
5. If verification succeeds, Instance A extracts B's public key. If verification fails, communication is stopped.

### 3. Key Exchange and Messaging

1. Instance A and Instance B perform the selected RSA or Diffie-Hellman key exchange using the verified public-key information.
2. Both instances compute or establish the shared symmetric key.
3. The sender encrypts the message using AES or DES.
4. The encrypted message is sent to the receiver's endpoint via HTTP.
5. The receiver decrypts the message using the shared symmetric key.

## Deliverables

Source code for the application, including:

- Cryptographic algorithm implementations (RSA or Diffie-Hellman; AES or DES).
- HTTP-based client-server communication.
- A simple graphical interface for facilitating the usage of any instance.
- A CA component that supports CA key generation, CSR processing, certificate signing and issuance, renewal, and certificate retrieval.
- Endpoint functionality for certificate enrollment, local certificate and private-key storage, certificate verification, and public-key extraction.

Detailed documentation explaining:

- Implementation of cryptographic algorithms.
- The PKI architecture and certificate lifecycle, including enrollment, renewal, retrieval, and verification.
- Setup instructions for running the CA and messaging instances.
- Examples of sending and receiving messages.

## Sample Message Flow

### 1. Certificate Enrollment and Initialization

1. The CA is initialized and its trusted public key or root CA certificate is configured on the participating instances.
2. Instance A generates its public-private key pair and submits a CSR containing its identity and public key to the CA.
3. The CA validates the request and signs and issues A's certificate.
4. Instance B performs the same process and obtains its own certificate.
5. Each instance stores its certificate and private key locally. If an instance's certificate later expires, it requests a renewed certificate from the CA.

### 2. Key Exchange

1. Instance A wants to communicate with Instance B.
2. Instance A requests B's certificate from the CA.
3. The CA returns B's certificate.
4. Instance A verifies the certificate using the CA's trusted public key and checks its validity period and identity.
5. Instance A extracts B's public key from the verified certificate.
6. Instance A and Instance B use the selected RSA or Diffie-Hellman mechanism to establish or exchange a symmetric key.

### 3. Messaging

1. Instance A encrypts the message using the shared symmetric key.
2. The encrypted message is sent via HTTP POST to Instance B.
3. Instance B decrypts the message using the shared symmetric key.

## Additional Implementation Notes

- The CA public key or root CA certificate must be trusted and configured on endpoints in advance; an endpoint must not blindly trust a CA key downloaded over an unauthenticated connection.
- The CA should validate that an endpoint is authorized to request a certificate for the identity it claims.
- Standard libraries may be used for X.509 certificate and CSR encoding/parsing if desired, while the selected core cryptographic algorithms remain implemented from scratch as required by the original project.

---


# Important Notes 

Chosen Language : Python FastAPI

All Cryptographic Steps done Must be shown in the GUI ( Handshakes, Keygen, Certificate activities)

What is to be implemented


*End of Project Description*