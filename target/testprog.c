#include <stdio.h>

int sum(int a, int b)
{
    return a+b;
}

int main()
{
    printf("Welcome to the test program\n");

    for(int i=0;i<3;i++)
    {
        printf("Sum of %d and %d is: %d\n",i+2,i+3,sum(i+2,i+3));
    }

    printf("Thanks for using my program!\n");

    return 0;
}
