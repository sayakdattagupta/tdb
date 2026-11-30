#include <stdio.h>
#include <sys/types.h>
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
        printf("child: %d parent: %d\n",getpid(),getppid());
    }
    else
    {
        printf("child: %d parent: %d\n",child,getpid());
    }

    return 0;
}
