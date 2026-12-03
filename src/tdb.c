#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/types.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/user.h>
#include <stdint.h>
#include <unistd.h>
#include <limits.h>
#include <signal.h>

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
        int flag = 0;
        unsigned long base = 0;
        unsigned long break_addr = 0;
        unsigned long pdata;
        unsigned long trap_data;
        struct user_regs_struct regs;
        int hitc = 0;


        char rpath[PATH_MAX];

        if(realpath(argv[1],rpath)==NULL)
        {
            perror("could not resolve path");
            return 1;
        }

        do {
            result = waitpid(child,&status,0);
            if(result<0)
            {
                perror("waitpid failed");
                return 1;
            }

            if(WIFSTOPPED(status)) {
                printf("Child stopped by signal %d\n",WSTOPSIG(status));

                if(flag==0) {

                    char path[PATH_MAX];
                    char linbuff[PATH_MAX + 128];
                    char* exe = rpath;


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

                    while(fgets(linbuff, sizeof(linbuff), fp) != NULL) {
                        unsigned long start, end, off;
                        char name[PATH_MAX];


                        int n = sscanf(linbuff, "%lx-%lx %*s %lx %*s %*u %4095s",
                                &start, &end, &off, name);

                        if (n == 4 && off == 0 && strcmp(name, exe) == 0) {
                            base = start;
                            printf("base: 0x%lx\n",base);
                            printf("offset: 0x%lx\n",offset);
                            printf("base+offset: 0x%lx\n",base+offset);
                            break_addr = base+offset;
                            break;
                        }
                    }

                    fclose(fp);

                    if(!base)
                    {
                        fprintf(stderr,"could not resolve base\n");
                        return 1;
                    }

                    errno = 0;
                    pdata = ptrace(PTRACE_PEEKDATA,child,(void*)break_addr,NULL);
                    if(errno)
                    {
                        perror("unable to peek");
                        return 1;
                    }
                    uint8_t lowb = (uint8_t)(pdata & 0xFF);
                    printf("word: 0x%lx\n",pdata);
                    printf("low 8: 0x%02x\n",lowb);

                    errno = 0;
                    trap_data = (pdata & ~0xFFL) | 0xCC;
                    ptrace(PTRACE_POKEDATA,child,(void*)break_addr,(void*)trap_data);
                    if(errno)
                    {
                        perror("error poking");
                        return 1;
                    }

                    errno = 0;
                    unsigned long pmdata = ptrace(PTRACE_PEEKDATA,child,(void*)break_addr,NULL);

                    if(errno)
                    {
                        perror("unable to peek");
                        return 1;
                    }

                    printf("trap word: 0x%lx\n",pmdata);

                    flag = 1;

                }

                long int handback;

                if(WSTOPSIG(status)==SIGTRAP) {
                    errno=0;
                    handback = 0;
                    ptrace(PTRACE_GETREGS,child,NULL,&regs);
                    if(errno)
                    {
                        perror("error accessing regs");
                        return 1;
                    }

                    if(regs.rip==break_addr+1)
                    {
                        hitc+=1;
                        printf("\n");
                        printf("hit #%d\n",hitc);
                        printf("rip: 0x%llx\n",regs.rip);
                        printf("rsp: 0x%llx\n",regs.rsp);
                        printf("rbp: 0x%llx\n",regs.rbp);
                        printf("rax: 0x%llx\n",regs.rax);
                        printf("rdi: 0x%llx\n",regs.rdi);
                        printf("rsi: 0x%llx\n",regs.rsi);

                        errno = 0;
                        ptrace(PTRACE_POKEDATA,child,(void*)break_addr,(void*)pdata);
                        if(errno)
                        {
                            perror("could not restore original code");
                            return 1;
                        }

                        regs.rip = break_addr;

                        errno = 0;
                        ptrace(PTRACE_SETREGS,child,NULL,&regs);
                        if(errno)
                        {
                            perror("could not reset regs");
                            return 1;
                        }

                        errno = 0;
                        ptrace(PTRACE_SINGLESTEP,child,NULL,NULL);
                        if(errno)
                        {
                            perror("could not singlestep");
                            return 1;
                        }

                        pid_t sresult;
                        int sstatus = 0;

                        sresult = waitpid(child,&sstatus,0);

                        if(sresult<0)
                        {
                            perror("singlestep waitpid failed");
                            return 1;
                        }

                        if(WIFSTOPPED(sstatus)){
                            if(WSTOPSIG(sstatus)!=SIGTRAP)
                            {
                                fprintf(stderr,"not a SIGTRAP\n");
                                return 1;
                            }
                        }

                        errno = 0;
                        ptrace(PTRACE_POKEDATA,child,(void*)break_addr,(void*)trap_data);
                        if(errno)
                        {
                            perror("rearming failed");
                            return 1;
                        }

                    }
                }
                else
                    handback = WSTOPSIG(status);

                if(ptrace(PTRACE_CONT,child,NULL,(void*)handback)<0)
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
        }while(result>=0);
    }

    return 0;
}
