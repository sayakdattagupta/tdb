#include <stdio.h>
#include <sys/types.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <unistd.h>

int main(int argc, char* argv[])
{
    if(argc!=3)
    {
        fprintf(stderr, "Format should be 'tdb <program_path> <offset>'\n");
        return 1;
    }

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

        do {
            result = waitpid(child,&status,0);
            if(result<0)
            {
                perror("waitpid failed");
                return 1;
            }

            if(WIFSTOPPED(status)) {
                printf("Child stopped by signal %d\n",WSTOPSIG(status));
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
        }while(result>=0);
    }

    return 0;
}
