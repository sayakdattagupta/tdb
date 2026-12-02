#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/types.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <unistd.h>
#include <limits.h>

int main(int argc, char* argv[])
{
    if(argc!=3)
    {
        fprintf(stderr, "Format should be 'tdb <program_path> <offset>'\n");
        return 1;
    }

    const char *stroff = argv[2];
    char *endptr;
    errno = 0;

    unsigned long offset = strtoul(stroff,&endptr,16);

    if (strchr(stroff, '-') != NULL) {
        fprintf(stderr,"Negative values are not allowed\n");
        return 1;
    }

    if (endptr == stroff) {
        fprintf(stderr,"No hex digits found\n");
        return 1;
    }

    if (*endptr != '\0') {
        fprintf(stderr,"Leftover character\n");
        return 1;
    }

    if (errno == ERANGE) {
        fprintf(stderr,"Number out of range\n");
        return 1;
    }

    printf("[tdb] offset: 0x%lX\n", offset);

    pid_t child = fork();

    if(child<0)
    {
        perror("could not fork");
        return 1;
    }
    else if(child==0)
    {
        if(ptrace(PTRACE_TRACEME,0,NULL,NULL)<0)
        {
            perror("ptrace failed");
            _exit(1);
        }

        if(execvp(argv[1],&argv[1])<0)
        {
            perror("exec failed");
            _exit(1);
        }
    }
    else
    {
        int status;
        pid_t result;
        int flag = 1;

        do {
            result = waitpid(child,&status,0);
            if(result<0)
            {
                perror("waitpid failed");
                return 1;
            }

            if(WIFSTOPPED(status)) {
                printf("Child stopped by signal %d\n",WSTOPSIG(status));
                char path[PATH_MAX];

                if(snprintf(path,sizeof(path),"/proc/%ld/maps",(long)result)<0)
                {
                    perror("pid path parsing error");
                    return 1;
                }

                FILE *fp = fopen(path,"r");

                if(fp==NULL)
                {
                    perror("error opening pid map");
                    return 1;
                }

                char linbuff[512];

                while (fgets(linbuff, sizeof(linbuff), fp) != NULL) {
                    printf("%s", linbuff);
                }

                fclose(fp);

                if(ptrace(PTRACE_CONT,child,NULL,NULL)<0)
                {
                    perror("could not resume");
                    return 1;
                }
            } 
            if(WIFEXITED(status)) {
                printf("Child exited normally with status %d\n", WEXITSTATUS(status));
                break;
            }
            if(WIFSIGNALED(status)) {
                printf("Child was killed by signal %d\n", WTERMSIG(status));
                break;
            }
        }while(result>=0&&flag!=0);
    }

    return 0;
}
