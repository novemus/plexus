# Change Log

## 3.4.5 (Dec 13, 2026)

- Bump libtubus dependency to version 1.3.2
- Bump libwormhole dependency to version 1.3.4

## 3.4.4 (Nov 11, 2026)

- fix of the email rendezvous silent failure

## 3.4.3 (Oct 31, 2026)

- Using classic STUN protocol for full investigation of NAT
- Upgrade of the opendht dependency to version 4.4.0
- Upgrade of the wormhole dependency to version 1.3.3
- Upgrade of the ricochet dependency to version 1.0.1

## 3.4.2 (Jul 31, 2026)

- Ability to configure list of stun servers

## 3.4.1 (Jul 11, 2026)

- Optimization of working with the relay
- Fix of the bug with route condition
- Fix of the bug with inability to connect to UDP peer with server role and public IP

## 3.4.0 (Jun 14, 2026)

- Support of indirect connections via Ricochet relay server

## 3.3.0 (Mar 31, 2026)

- Ability to punch NAT using STUN over TCP
- Ability to negotiate client/server role for the application
- Ability to negotiate UDP/TCP/SSL protocol for multi protocol application
- More flexible negotiation to overcame the strict NAT
- Link with libtubus 1.3.0
- Link with libwormhole 1.3.0

## 3.2.3 (Mar 29, 2026)

- Fixed the bug with the loss of email messages
- Fixed the "Address is already in use" error on application launching

## 3.2.2 (Fef 10, 2026)

- Link with libtubus 1.2.5
- Link with libwormhole 1.2.6

## 3.2.1 (Jan 14, 2026)

- Added RelWithDebInfo presets.
- Added RPM package presets.
- Improved build scripts.
- Introduced Github workflow.

## 3.2.0 (Aug 28, 2025)

- Added functions to investigate NAT, forward and receive service advent.

## 3.1.4 (Mar 23, 2025)

- Increased reliability of DHT rendezvous.

## 3.1.3 (Mar 8, 2025)

- Fixed handshake race when using DHT rendezvous.

## 3.1.2 (Feb 26, 2025)

- The CMake project has been reorganized.

## 3.1.1 (Nov 17, 2024)

- Link with opendht version 3.2 to stabilize the DHT rendezvous

## 3.1.0 (Aug 1, 2024)

- The ability to use DHT as the rendezvous.

## 3.0.1 (May 31, 2024)

- Build with default boost library.
- S/MIME mailing fix.

## 3.0.0 (March 30, 2024)

- Added the ability to accept several peers. Implemented the library build.

## 2.2.1 (December 18, 2023)

- Added the debian build package files and improved CMake build scripts.

## 2.2.0 (October 8, 2023)

- Updating `wormhole` tool to 1.1.0 version.

## 2.1.2 (May 13, 2023)

- Updating `wormhole` tool to 1.0.2 version.

## 2.1.1 (February 20, 2023)

- The `wormhole` tool is integrated to provide the possibility of forwarding a remote TCP service to a local interface.
- The ability to specify an custom arguments for executable command, including using *plexus* wildcards.
- Support for ini-like configuration files.

## 2.1.0 (September 2, 2022)

- Upgraded handshake message format and added the experimental ability to punch TCP hole by SYN packet tracing.

## 2.0.1 (August 15, 2022)

- Accumulated fixes and improvements.

## 2.0.0 (August 4, 2022)

- Altered the procedure for punching a *passage* between peers and changed the format of plexus messages.

## 1.0.0 (July 15, 2022)

- First release of the `plexus`. This tool is designed to make the possibility of establishing a direct network connection between applications running on machines located behind NATs.
