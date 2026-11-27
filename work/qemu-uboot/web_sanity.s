.syntax unified
.arm
.text
.global _start

.macro syscall number
    movw r7, #\number
    svc #0
.endm

_start:
    ldm sp, {r8, r9, r10}           @ argc, argv[0], optional port
    sub sp, sp, #1024
    mov r0, #2                     @ AF_INET
    mov r1, #1                     @ SOCK_STREAM
    mov r2, #0
    syscall 281                    @ socket
    cmp r0, #0
    blt error
    mov r4, r0
    adr r1, loopback
    ldm r1, {r0-r3}
    stm sp, {r0-r3}
    cmp r8, #1
    beq server

    mov r2, #0
    mov r3, #10
port_digit:
    ldrb r1, [r10], #1
    subs r1, r1, #48
    cmp r1, #9
    mlals r2, r2, r3, r1
    bls port_digit
    rev16 r2, r2
    strh r2, [sp, #2]
    mov r0, r4
    mov r1, sp
    mov r2, #16
    syscall 283                    @ connect
    cmp r0, #0
    blt error

    mov r0, r4
    adr r1, request
    movw r2, #:lower16:request_end-request
    syscall 4                      @ write
    cmp r0, #0
    blt error

    str r4, [sp]
    mov r0, #1                     @ POLLIN
    str r0, [sp, #4]
    mov r0, sp
    mov r1, #1
    movw r2, #1500
    syscall 168                    @ poll
    cmp r0, #0
    blt error
    beq timeout
    mov r0, r4
    mov r1, sp
    mov r2, #1024
    syscall 3                      @ read
    cmp r0, #0
    blt error
    beq timeout
    mov r2, r0
    mov r0, #1
    mov r1, sp
    syscall 4                      @ write to stdout
    b success

server:
    mov r0, r4
    mov r1, sp
    mov r2, #16
    syscall 282                    @ bind
    cmp r0, #0
    blt error
    mov r0, r4
    mov r1, #1
    syscall 284                    @ listen
    cmp r0, #0
    blt error
    mov r0, r4
    mov r1, #0
    mov r2, #0
    syscall 285                    @ accept
    cmp r0, #0
    blt error
    mov r4, r0
    mov r1, sp
    mov r2, #1024
    syscall 3                      @ read the request
    cmp r0, #0
    ble error
    mov r0, r4
    adr r1, response
    movw r2, #:lower16:response_end-response
    syscall 4                      @ write
    cmp r0, #0
    blt error

success:
    mov r0, #0
    syscall 1                      @ exit
error:
    rsb r0, r0, #0
    syscall 1
timeout:
    mov r0, #124
    syscall 1

.align 2
loopback:
    .hword 2
    .byte 0x49, 0xc8, 127, 0, 0, 1
    .space 8
request:
    .ascii "GET / HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n"
request_end:
response:
    .ascii "HTTP/1.0 200 OK\r\nContent-Length: 7\r\n\r\nVKPROBE"
response_end:
