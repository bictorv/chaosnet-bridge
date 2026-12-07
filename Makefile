all:	cbridge tools

cbridge:	.FORCE
	${MAKE} -C src

tools:	.FORCE
	${MAKE} -C tools

clean:	.FORCE
	${MAKE} -C src clean
	${MAKE} -C tools clean

.FORCE:
