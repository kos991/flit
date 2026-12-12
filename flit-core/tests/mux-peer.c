// Loopback-only QEMU fixture for VLESS command 3, one TCP flow per carrier.
// The test supplies the HTTP responses. Nothing is relayed off the guest.
#include <arpa/inet.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

struct client { int fd, primary; };
static int take(int fd, void *buf, size_t n) {
    return recv(fd, buf, n, MSG_WAITALL) == (ssize_t)n;
}

static void reply(int fd, unsigned char *id, const char *text) {
    size_t n = strlen(text);
    unsigned char h[] = {0,4,id[0],id[1],2,1,n>>8,n&255};
    send(fd,h,sizeof h,MSG_NOSIGNAL);
    send(fd,text,n,MSG_NOSIGNAL);
}

static void *serve(void *ptr) {
    struct client c = *(struct client *)ptr;
    free(ptr);
    int fd = c.fd, port = 0;
    unsigned char h[512], payload[16384];
    if (!take(fd,h,19) || h[0] || h[17] || h[18]!=3) goto end;
    send(fd,"\0\0",2,MSG_NOSIGNAL);
    puts("MUX-CARRIER");
    while (take(fd,h,2)) {
        unsigned n=h[0]*256+h[1];
        if (n<4 || n>sizeof h || !take(fd,h,n)) break;
        if (h[2]==1 && n>=7) port=h[5]*256+h[6];
        if (!(h[3]&1)) continue;
        if (!take(fd,payload,2)) break;
        unsigned size=payload[0]*256+payload[1];
        if (size>sizeof payload || !take(fd,payload,size)) break;
        printf("MUX port=%d id=%u primary=%d\n",port,h[0]*256+h[1],c.primary);
        if (port==80) {
            if (c.primary && !access("/tmp/primary-probe-failure",F_OK)) {
                puts("PRIMARY-PROBE-FAIL");
                reply(fd,h,"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\n\r\n");
            } else {
                reply(fd,h,"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n");
                puts(c.primary ? "PRIMARY-PROBE-OK":"BACKUP-PROBE-OK");
            }
        } else if (port==18084 && c.primary) {
            reply(fd,h,"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nA");
            puts("PRIMARY-FLOW-OPEN");
            for(int i=0;i<460;i++) {
                if (!access("/tmp/verify-new-node",F_OK)) { reply(fd,h,"B"); break; }
                usleep(100000);
            }
        } else if (port==18083) {
            if (c.primary) reply(fd,h,"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nstandalone");
            else reply(fd,h,"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nbackup");
        }
        unsigned char endframe[]={0,4,h[0],h[1],3,0};
        send(fd,endframe,sizeof endframe,MSG_NOSIGNAL);
        usleep(200000);
        break;
    }
end:
    close(fd);
    return NULL;
}
int main(int argc,char **argv) {
    int port=argc>1 ? atoi(argv[1]):10080;
    struct sockaddr_in a={.sin_family=AF_INET,.sin_port=htons(port),.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    int s=socket(AF_INET,SOCK_STREAM,0);
    if(bind(s,(void*)&a,sizeof a) || listen(s,32)) return 2;
    setvbuf(stdout,NULL,_IOLBF,0);
    for(;;) {
        int fd=accept(s,NULL,NULL);
        if(fd<0) return 3;
        struct client *c=malloc(sizeof *c);
        *c=(struct client){fd,port==10080};
        pthread_t t;
        if (pthread_create(&t,NULL,serve,c)) return 4;
        pthread_detach(t);
    }
}
