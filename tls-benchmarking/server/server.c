/* server-pq-tls13.c
 *
 * Copyright (C) 2021 wolfSSL Inc.
 *
 * This file is part of wolfSSL. (formerly known as CyaSSL)
 *
 * wolfSSL is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * wolfSSL is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301, USA
 */

/* the usual suspects */
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

/* socket includes */
#include <sys/socket.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <unistd.h>

#define HAVE_SIGNAL
#ifdef HAVE_SIGNAL
#include <signal.h>        /* signal */
#endif
/* wolfSSL */
#include <wolfssl/options.h>
#include <wolfssl/ssl.h>
#include <wolfssl/wolfio.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/logging.h>

#if defined(WOLFSSL_TLS13) && defined(WOLFSSL_HAVE_MLKEM) && \
    defined(HAVE_DILITHIUM)

#define DEFAULT_PORT 11111
#define CERT_FILE "/mnt/c/Users/User/Downloads/mldsa44_entity_cert.pem"
#define KEY_FILE  "/mnt/c/Users/User/Downloads/mldsa44_entity_key.pem"


/* Callback function for TLS v1.3 secrets for use with Wireshark */
static int Tls13SecretCallback(WOLFSSL* ssl, int id, const unsigned char* secret,
    int secretSz, void* ctx)
{
    int i;
    const char* str = NULL;
    unsigned char serverRandom[32];
    int serverRandomSz;
    XFILE fp = stderr;
    if (ctx) {
        fp = XFOPEN((const char*)ctx, "ab");
        if (fp == XBADFILE) {
            return BAD_FUNC_ARG;
        }
    }

    serverRandomSz = (int)wolfSSL_get_server_random(ssl, serverRandom,
        sizeof(serverRandom));

    if (serverRandomSz <= 0) {
        printf("Error getting server random %d\n", serverRandomSz);
    }

#if 0
    printf("TLS Server Secret CB: Rand %d, Secret %d\n",
        serverRandomSz, secretSz);
#endif

    switch (id) {
        case CLIENT_EARLY_TRAFFIC_SECRET:
            str = "CLIENT_EARLY_TRAFFIC_SECRET"; break;
        case EARLY_EXPORTER_SECRET:
            str = "EARLY_EXPORTER_SECRET"; break;
        case CLIENT_HANDSHAKE_TRAFFIC_SECRET:
            str = "CLIENT_HANDSHAKE_TRAFFIC_SECRET"; break;
        case SERVER_HANDSHAKE_TRAFFIC_SECRET:
            str = "SERVER_HANDSHAKE_TRAFFIC_SECRET"; break;
        case CLIENT_TRAFFIC_SECRET:
            str = "CLIENT_TRAFFIC_SECRET_0"; break;
        case SERVER_TRAFFIC_SECRET:
            str = "SERVER_TRAFFIC_SECRET_0"; break;
        case EXPORTER_SECRET:
            str = "EXPORTER_SECRET"; break;
    }

    fprintf(fp, "%s ", str);
    for (i = 0; i < (int)serverRandomSz; i++) {
        fprintf(fp, "%02x", serverRandom[i]);
    }
    fprintf(fp, " ");
    for (i = 0; i < secretSz; i++) {
        fprintf(fp, "%02x", secret[i]);
    }
    fprintf(fp, "\n");

    if (fp != stderr) {
        XFCLOSE(fp);
    }

    return 0;
}
#endif /* HAVE_SECRET_CALLBACK */

static int mSockfd = SOCKET_INVALID;
static int mConnd = SOCKET_INVALID;
static int mShutdown = 0;

/* simple logging callback for server -> forward to stderr */
static void server_wolfssl_log_cb(const int lvl, const char *const msg)
{
    (void)lvl;
    if (msg)
        fprintf(stderr, "wolfssl: %s\n", msg);
}

static double elapsed_ms(const struct timespec* start, const struct timespec* end)
{
    time_t sec = end->tv_sec - start->tv_sec;
    long nsec = end->tv_nsec - start->tv_nsec;
    return ((double)sec * 1000.0) + ((double)nsec / 1000000.0);
}

static void cleanup_client_connection(WOLFSSL** ssl)
{
    if (ssl != NULL && *ssl != NULL) {
        wolfSSL_shutdown(*ssl);
        wolfSSL_free(*ssl);
        *ssl = NULL;
    }
    if (mConnd != SOCKET_INVALID) {
        close(mConnd);
        mConnd = SOCKET_INVALID;
    }
}

#ifdef HAVE_SIGNAL
static void sig_handler(const int sig)
{
    fprintf(stderr, "SIGINT handled = %d.\n", sig);

    mShutdown = 1;
    if (mConnd != SOCKET_INVALID) {
        close(mConnd);           /* Close the connection to the client   */
        mConnd = SOCKET_INVALID;
    }
    if (mSockfd != SOCKET_INVALID) {
        close(mSockfd);          /* Close the socket listening for clients   */
        mSockfd = SOCKET_INVALID;
    }
}
#endif /* HAVE_SIGNAL */
#endif /* WOLFSSL_TLS13 && WOLFSSL_HAVE_MLKEM && HAVE_DILITHIUM */

int main(int argc, char** argv)
{
    int ret = 0;

#if defined(WOLFSSL_TLS13) && defined(WOLFSSL_HAVE_MLKEM) && \
    defined(HAVE_DILITHIUM)

    struct sockaddr_in servAddr;
    struct sockaddr_in clientAddr;
    socklen_t          size = sizeof(clientAddr);
    char               buff[256];
    int                msgIndex;
    unsigned long      sessionCount = 0;
    unsigned long      issueCount = 0;

    /* declare wolfSSL objects */
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL*     ssl = NULL;

    char *cert_file = CERT_FILE;
    char *key_file  = KEY_FILE;

#ifdef HAVE_SIGNAL
    signal(SIGINT, sig_handler);
#endif

    if(argc == 3) {
        cert_file = argv[1];
        key_file  = argv[2];
    } else if (argc != 1) {
        printf("usage: %s <IPv4 address> [<cert file> <key file>]\n", argv[0]);
        printf("Default cert file: %s, key file: %s\n", cert_file, key_file);
        return 0;
    }

    /* Initialize wolfSSL */
    wolfSSL_Init();

    /* Enable wolfSSL debug logging to stderr */
    wolfSSL_SetLoggingCb(server_wolfssl_log_cb);
    wolfSSL_Debugging_ON();

    /* Create a socket that uses an internet IPv4 address,
     * Sets the socket to be stream based (TCP),
     * 0 means choose the default protocol. */
    if ((mSockfd = socket(AF_INET, SOCK_STREAM, 0)) == -1) {
        fprintf(stderr, "ERROR: failed to create the socket\n");
        goto exit;
    }

    /* Create and initialize WOLFSSL_CTX */
    if ((ctx = wolfSSL_CTX_new(wolfTLSv1_3_server_method())) == NULL) {
        fprintf(stderr, "ERROR: failed to create WOLFSSL_CTX\n");
        ret = -1;
        goto exit;
    }

    /* Diagnostic: ensure the cert file is readable and looks like PEM */
    {
        FILE* df = fopen(cert_file, "r");
        if (!df) {
            fprintf(stderr, "DIAG: fopen(%s) failed errno=%d (%s)\n", cert_file, errno, strerror(errno));
        }
        else {
            char head[256] = {0};
            size_t got = fread(head, 1, sizeof(head) - 1, df);
            head[got] = '\0';
            fprintf(stderr, "DIAG: cert file first bytes:\n%.200s\n", head);
            fclose(df);
        }
    }

    /* Load server certificates into WOLFSSL_CTX */
    if ((ret = wolfSSL_CTX_use_certificate_file(ctx, cert_file, WOLFSSL_FILETYPE_PEM))
        != WOLFSSL_SUCCESS) {
        fprintf(stderr, "ERROR: failed to load %s, please check the file.\n",
                cert_file);
        goto exit;
    }

    /* Load server key into WOLFSSL_CTX */
    if ((ret = wolfSSL_CTX_use_PrivateKey_file(ctx, key_file, WOLFSSL_FILETYPE_PEM))
        != WOLFSSL_SUCCESS) {
        fprintf(stderr, "ERROR: failed to load %s, please check the file.\n",
                key_file);
        goto exit;
    }


    /* Initialize the server address struct with zeros */
    memset(&servAddr, 0, sizeof(servAddr));

    /* Fill in the server address */
    servAddr.sin_family      = AF_INET;             /* using IPv4      */
    servAddr.sin_port        = htons(DEFAULT_PORT); /* on DEFAULT_PORT */
    servAddr.sin_addr.s_addr = INADDR_ANY;          /* from anywhere   */


    /* Bind the server socket to our port */
    if (bind(mSockfd, (struct sockaddr*)&servAddr, sizeof(servAddr)) == -1) {
        fprintf(stderr, "ERROR: failed to bind\n");
        goto exit;
    }

    /* Listen for a new connection, allow 5 pending connections */
    if (listen(mSockfd, 5) == -1) {
        fprintf(stderr, "ERROR: failed to listen\n");
        goto exit;
    }

    /* Continue to accept clients until mShutdown is issued */
    while (!mShutdown) {
        printf("Waiting for a connection...\n");

        /* Accept client connections */
        if ((mConnd = accept(mSockfd, (struct sockaddr*)&clientAddr, &size))
            == -1) {
            fprintf(stderr, "ERROR: failed to accept the connection, errno=%d\n\n", errno);
            issueCount++;
            continue;
        }
        sessionCount++;
        printf("Session %lu accepted\n", sessionCount);

        /* Create a WOLFSSL object */
        if ((ssl = wolfSSL_new(ctx)) == NULL) {
            fprintf(stderr, "ERROR: failed to create WOLFSSL object\n");
            issueCount++;
            cleanup_client_connection(&ssl);
            continue;
        }

#ifdef WOLFSSL_MLKEM_KYBER
        ret = wolfSSL_UseKeyShare(ssl, WOLFSSL_P521_KYBER_LEVEL5);
#else
        ret = wolfSSL_UseKeyShare(ssl, WOLFSSL_SECP521R1MLKEM1024);
#endif
        if (ret < 0) {
            fprintf(stderr, "ERROR: failed to set the requested group to "
        #ifdef WOLFSSL_MLKEM_KYBER
                            "WOLFSSL_P521_KYBER_LEVEL5.\n");
        #else
                            "WOLFSSL_SECP521R1MLKEM1024.\n");
        #endif
            issueCount++;
            cleanup_client_connection(&ssl);
            continue;
        }

        /* Attach wolfSSL to the socket */
        wolfSSL_set_fd(ssl, mConnd);

        /* Establish TLS connection */
        {
            struct timespec acceptStart;
            struct timespec acceptEnd;

            clock_gettime(CLOCK_MONOTONIC, &acceptStart);
            ret = wolfSSL_accept(ssl);
            clock_gettime(CLOCK_MONOTONIC, &acceptEnd);

            if (ret != WOLFSSL_SUCCESS) {
                int werr = wolfSSL_get_error(ssl, ret);
                fprintf(stderr, "wolfSSL_accept error = %d, errno=%d\n", werr, errno);
                issueCount++;
                cleanup_client_connection(&ssl);
                continue;
            }
            else {
                const char* version;
                const char* cipher;
                const char* group;

                version = wolfSSL_get_version(ssl);
                cipher = wolfSSL_get_cipher_name(ssl);
                group = wolfSSL_get_curve_name(ssl);
                printf("Client connected successfully\n");
                printf("Negotiated TLS version: %s\n", version ? version : "(null)");
                printf("Negotiated cipher suite: %s\n", cipher ? cipher : "(null)");
                printf("Negotiated group name: %s\n", group ? group : "(null)");
                printf("Session %lu handshake took %.2f ms\n",
                    sessionCount, elapsed_ms(&acceptStart, &acceptEnd));
            }
        }

    #ifdef HAVE_SECRET_CALLBACK
        wolfSSL_FreeArrays(ssl);
    #endif

        msgIndex = 1;
        while (!mShutdown) {
            struct timespec readStart;
            struct timespec readEnd;
            struct timespec writeEnd;
            char reply[256];
            size_t len;

            memset(buff, 0, sizeof(buff));
            clock_gettime(CLOCK_MONOTONIC, &readStart);
            ret = wolfSSL_read(ssl, buff, sizeof(buff) - 1);
            clock_gettime(CLOCK_MONOTONIC, &readEnd);
            if (ret < 0) {
                fprintf(stderr, "ERROR: failed to read message %d\n", msgIndex);
                issueCount++;
                break;
            }
            if (ret == 0) {
                printf("Client closed the TLS connection\n");
                break;
            }

            buff[ret] = '\0';
            printf("Client message %d: %s\n", msgIndex, buff);

            if (strncmp(buff, "shutdown", 8) == 0) {
                printf("Shutdown command issued!\n");
                mShutdown = 1;
            }

            memset(reply, 0, sizeof(reply));
            snprintf(reply, sizeof(reply),
                "server-reply-%d: received %d bytes", msgIndex, ret);
            len = strnlen(reply, sizeof(reply));

            ret = wolfSSL_write(ssl, reply, (int)len);
            clock_gettime(CLOCK_MONOTONIC, &writeEnd);
            if (ret != (int)len) {
                fprintf(stderr, "ERROR: failed to write message %d\n", msgIndex);
                issueCount++;
                break;
            }

            printf("Session %lu message %d read=%.2f ms service=%.2f ms\n",
                sessionCount, msgIndex,
                elapsed_ms(&readStart, &readEnd),
                elapsed_ms(&readStart, &writeEnd));
            msgIndex++;
        }

        /* Cleanup after this connection */
        cleanup_client_connection(&ssl);
        printf("Server summary: sessions=%lu issues=%lu\n", sessionCount, issueCount);
    }

    printf("Shutdown complete\n");

exit:
    /* Cleanup and return */
    if (ssl)
        wolfSSL_free(ssl);      /* Free the wolfSSL object              */
    if (mConnd != SOCKET_INVALID) {
        close(mConnd);           /* Close the connection to the client   */
        mConnd = SOCKET_INVALID;
    }
    if (mSockfd != SOCKET_INVALID) {
        close(mSockfd);          /* Close the socket listening for clients   */
        mSockfd = SOCKET_INVALID;
    }
    if (ctx)
        wolfSSL_CTX_free(ctx);  /* Free the wolfSSL context object          */
    wolfSSL_Cleanup();          /* Cleanup the wolfSSL environment          */

#else
    printf("This requires TLS 1.3, ML-DSA and ML-KEM (Kyber).\n");
    printf("Configure wolfssl like this:\n");
    printf("    ./configure --enable-kyber\n");
#endif /* WOLFSSL_TLS13 && WOLFSSL_HAVE_MLKEM && HAVE_DILITHIUM */

    (void)argc;
    (void)argv;

    return ret;
}
