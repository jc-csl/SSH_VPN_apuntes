# Web de ejercicios · SSH, túneles y VPN WireGuard

Versión online: https://jc-csl.github.io/SSH_VPN_apuntes/ · Repositorio: `git clone https://github.com/jc-csl/SSH_VPN_apuntes.git`

Administración de Sistemas Informáticos en Red · Servicios en Red e Internet · CFGS ASIR · Centro San Luis. Profesor: Juan Carlos San Román. Generada el 19/11/2026 a partir de "Apuntes SSH. Slides. I" (Tutorial completo de SSH: de novato a experto en conexiones seguras) y "Apuntes SSH. Slides. II" (Domina el pivoting, guía práctica de SSH tunneling). **Versión 2** (02/12/2026): añadida la unidad de **VPN con WireGuard** (teoría y 4 laboratorios).

- Abrir `index.html` en el navegador (no necesita servidor). Archivos: `index.html`, `lab.js`, `img/`.
- Misma familia visual que "Git y GitHub en la práctica" y "Claude Code" (navy + cobre, índice lateral, modo presentación con P / ← → / Esc / F, S abre la solución).
- Cabecera: logo Centro San Luis + **semáforo verde** y declaración de uso de IA (adaptación de apuntes propios).

## Contenido (9 unidades, 29 ejercicios)
| # | Unidad | Diapositivas y ejercicios |
|---|---|---|
| 1 | Cómo funciona SSH | Qué es · DH con pintura (**widget**: eliges los colores secretos, paso a paso) · DH matemático (**calculadora** + espía por fuerza bruta, primo pequeño y 2³¹−1) · conexión paso a paso (**secuencia de mensajes** por fases) · ficheros cliente/servidor · **autoevaluación** |
| 2 | Primeros pasos | 1 primera conexión y known_hosts · 2 ejecución remota y redirección · 3 REMOTE HOST IDENTIFICATION HAS CHANGED + `ssh-keygen -R` |
| 3 | Claves y cliente | 4 ssh-keygen · 5 ssh-copy-id · 6 copiar clave sin ssh-copy-id (CMD / PowerShell / bash) · 7 `~/.ssh/config` · 8 ssh-agent · 9 AWS con labsuser.pem (chmod 400) |
| 4 | Asegurar el servidor | sshd_config (primer valor gana, Include, sshd -t / -T) · tabla de directivas · 10 sin root y solo claves · 11 puerto 2222, AllowUsers, DenyUsers, MaxAuthTries |
| 5 | Archivos y apps | 12 scp · 13 sftp · 14 rsync --delete · 15 sshfs en WSL · 16 X11 |
| 6 | Túneles | requisitos (AllowTcpForwarding, GatewayPorts, -N -f) · **constructor de túneles** (-L, -L por bastión, -R, -R a otro equipo, -D; basado en los diagramas de clase) · 17 -L a MySQL · 18 -R + GatewayPorts · 19 -L por bastión · 20 SOCKS con AWS · 21 tsocks + instancia privada · 22 -J y ProxyJump |
| 7 | 2FA y VPN | 23 Google Authenticator · 24 sshuttle · rutas /1 (**widget** de tabla de rutas, con y sin /32) · 25 VPN -w tun con AWS |
| 8 | VPN con WireGuard | qué es (capa 3, UDP 51820, claves por equipo, peers) · instalación y claves (tabla resumen: qué va en `[Interface]` y en `[Peer]` de cada lado) · configuración del servidor y configuración del cliente (un `wg0.conf` y una tabla "campo → qué poner" por lado) · NAT con `MASQUERADE` en el servidor y en el cliente que comparte su red, para navegar de una red a la otra · `AllowedIPs`: en el servidor, quién es cada cliente (su IP /32 y su red, si la tiene); en el cliente, a dónde va por la VPN (split tunnel / túnel completo) · arrancar y comprobar (`wg-quick`, `systemctl enable --now wg-quick@wg0`, `wg show`, `ip route get`) · 26 cliente ⇄ servidor · 27 split tunnel y túnel completo (ip_forward persistente, NAT hacia la red de la empresa y hacia Internet en PostUp/PostDown) · Docker con `lscr.io/linuxserver/wireguard` · 28 servidor con Docker Compose · site-to-site · 29 unir dos sedes (Raspberry Pi + VM de Proxmox, DDNS, redirección de puertos, rutas en la LAN, reinicio) |
| 9 | Referencia | chuleta (SSH y WireGuard), errores frecuentes, matices importantes, glosario con buscador, créditos |

## Laboratorio (lab.js)
Cada ejercicio tiene **🧪 Practicar en el laboratorio** (también en la barra superior). Enlace directo: `index.html#lab-<id>` (p. ej. `#lab-e-tunel-r`).
- Mundo simulado: `pc-aula` (192.168.8.230), `server` (192.168.8.105, alumno/alumno), `bastion` (192.168.8.110 y 10.10.0.1, student/student), `interno` (10.10.0.20, solo clave), `aws` (54.234.203.133, ubuntu + labsuser.pem, interfaz ens5) y `aws2` (172.31.26.156, privada). En WireGuard: `cliente` (el equipo del alumno, 192.168.8.230) y `servidor` (203.0.113.10, IP pública, atajo `ssh servidor`, con la red privada 10.20.0.0/24 y un NAS en 10.20.0.30) y, en el site-to-site, `equipo-a` en la sede A (192.168.1.50), la Raspberry Pi (192.168.1.250), la VM de la sede B (172.26.44.99, interfaz ens18) y su intranet (172.26.44.20), con `sede-a.ddns.net` / `sede-b.ddns.net`.
- Se simula: known_hosts y huellas, claves con passphrase, permisos de la clave privada, authorized_keys, ssh-agent y `-A`, `~/.ssh/config` (HostName, User, Port, IdentityFile, ProxyJump), sshd_config (se aplica al reiniciar; primer valor gana; Include; errores de sintaxis tumban el servicio), PAM + Google Authenticator (comando `movil` = la app del móvil), sudo, scp/sftp/rsync/sshfs, X11, túneles -L/-R/-D con GatewayPorts y AllowTcpForwarding, -J, tsocks, sshuttle, `-w` con tun0, ip addr/link/route, sysctl, iptables MASQUERADE, curl/nc/mysql/ping y el colapso del túnel si faltan las rutas correctas.
- WireGuard: `wg genkey/pubkey/show/set`, `wg-quick up/down` (con la salida real, PreUp/PostUp/PostDown, `%i`, DNS que exige resolvconf, aviso de fichero legible), `systemctl enable --now wg-quick@…` y `journalctl`, handshake con claves cruzadas, Endpoint y redirección de puertos UDP, `AllowedIPs` en los dos sentidos (rutas y filtro de origen), túnel completo con la tabla 51820, `ip_forward` (también persistente con `sysctl -p` y `/etc/sysctl.d`), NAT o ruta de vuelta, `reboot` (solo arranca lo habilitado), `umask` y permisos de `/etc/wireguard`. Docker: `docker compose up -d/logs/ps/down`, `docker exec`, NET_ADMIN, puertos `/udp` y la generación de peers de la imagen de linuxserver.
- Procesos y opciones como en Linux: `ps` (sin opciones no muestra los `ssh -f`), `ps aux`, `pgrep -af`, `pkill` (sin `-f` solo compara el nombre del proceso), `killall`, `echo $?`; opciones de ssh juntas (`-fNL`) o tras el destino.
- Si una orden falla por la red o la VPN, el simulador añade una línea `(Simulador)` con la causa (lo que en la realidad tendrías que averiguar).
- **Comprobar** revisa el estado final (✓/✗ con pista). **Solución** muestra además qué comandos de la solución has usado. **Reiniciar** vuelve al punto de partida.
- Los escenarios y comprobaciones están en `SPECS` dentro de `lab.js`. Tras cambiarlos: `node lab.test.js` (ejecuta la solución modelo de cada ejercicio, exige que pase todo y que nada pase sin hacer nada).
- Límites: no hay navegador real (el proxy SOCKS se prueba con `curl --socks5-hostname`); sshuttle y `ssh -N` sin `-f` quedan en segundo plano en vez de bloquear la terminal; no se simulan `Match`, `scp -3` ni la redirección `<`.

## Matices añadidos respecto a los apuntes
- Diapositiva de conexión: el esquema "el cliente cifra la clave simétrica con la pública del servidor" es de SSH-1/TLS con RSA; en SSH-2 la clave sale de DH y la clave de host solo firma. No se reproduce esa imagen.
- Nota cuántica: la amenaza principal es para la criptografía asimétrica (Shor); el simétrico solo se debilita (Grover). Se menciona el intercambio híbrido post-cuántico de OpenSSH 9.x.
- sshd_config: en cada opción gana el primer valor (Ubuntu trae `KbdInteractiveAuthentication no` sin comentar) y `sshd_config.d/` se lee al principio; `ChallengeResponseAuthentication` es el nombre antiguo de `KbdInteractiveAuthentication`; con `UsePAM yes` y Kbd en yes se sigue pudiendo entrar con contraseña.
- 2FA: se explica por qué pide código **y** contraseña (pila PAM: `@include common-auth`).
- VPN -w: faltaba `ip link set tun0 up` en los dos extremos y la ruta /32 al servidor antes de las /1 (sin ella, la IP pública del servidor cae en 0.0.0.0/1 y el túnel colapsa). En EC2 la interfaz es `ens5`. Se recomienda `PermitRootLogin prohibit-password` y copiar el authorized_keys de ubuntu al de root.
- `sudo ssh` / `sudo sshuttle` usan el `~/.ssh/config` de root: por eso en la VPN se usa `-i` y la IP, y sshuttle se lanza sin sudo.
- `mysql -h localhost` usa el socket Unix e ignora `-P`: en el túnel -L se usa `-h 127.0.0.1`.
- tsocks está anticuado: se menciona `proxychains4`. Ubuntu 24.04 usa activación por socket (cambiar Port requiere `daemon-reload` + `restart ssh.socket`).
- WireGuard: el servidor no tiene que estar en AWS (vale cualquier equipo con IP pública). La teoría separa, como el README de [mjtechguy/wireguard-site-to-site](https://github.com/mjtechguy/wireguard-site-to-site), la configuración del servidor y la del cliente, con los valores a cambiar en mayúsculas. En el site-to-site se sigue el documento de referencia (wg set %i private-key, PreUp con ip_forward, MASQUERADE en PostUp) y se avisa de redes solapadas, de las redes de Docker y de las rutas en los equipos de la LAN (`ip route add` / `route -p add`).
- Erratas corregidas: `ssh-copy.id` → `ssh-copy-id`; "Diapositiva 15" de GatewayPorts → enlace a la diapositiva de requisitos.
